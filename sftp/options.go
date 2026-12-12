package sftp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/sftp/internal/session"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultPort         = "22"
	DefaultDialTimeout  = session.DefaultDialTimeout
	DefaultCallTimeout  = defaults.CallTimeout
	DefaultRetryTimeout = defaults.RetryTimeout
	DefaultKeepAlive    = defaults.KeepAlive
	DefaultMaxInFlight  = 32
	DefaultMaxOpenFiles = defaults.MaxOpenFiles
	DefaultReadAhead    = 1 << 20
	DefaultMaxReadFile  = defaults.MaxReadFile
	DefaultMaxEntries   = defaults.MaxEntries
)

// Limits on option values.
const (
	maxInFlightLimit = 256
	maxReadSizeLimit = 1 << 20
	minReadSize      = 4096
	maxReadAhead     = 64 << 20
)

// HostKeyPolicy says how the server's host key is checked. It reads from
// the URL parameter hostkey as "default" or "strict". "accept-new" and
// "insecure" can only be set from Go code, with [WithHostKeyPolicy] and
// [WithInsecureHostKey]: a link must not be able to weaken the check.
type HostKeyPolicy = session.HostKeyPolicy

// Host key policies.
const (
	// HostKeyDefault checks known_hosts and asks the trust provider of the
	// credentials helper (fs.WithCredentials) about unknown and changed
	// keys. Without one it is [HostKeyAcceptNew]: trust on first use. It is
	// the default.
	HostKeyDefault = session.HostKeyDefault

	// HostKeyStrict accepts only keys listed in a known_hosts file, and
	// never asks anyone.
	HostKeyStrict = session.HostKeyStrict

	// HostKeyAcceptNew appends the key of an unknown host to the first
	// known_hosts file (trust on first use) and rejects a changed key. It
	// ignores the application's trust provider.
	HostKeyAcceptNew = session.HostKeyAcceptNew

	// HostKeyInsecure accepts any key and logs a warning. Go code only.
	HostKeyInsecure = session.HostKeyInsecure
)

// HostKeyError is the error for a host key that the policy rejected. It
// carries the offered key's fingerprint and, for a changed key, the
// fingerprints that are on file, so an application can ask the user.
type HostKeyError = session.HostKeyError

// Sentinel errors, matched with [errors.Is].
var (
	// ErrHostKey matches every [*HostKeyError].
	ErrHostKey = session.ErrHostKey

	// ErrAuth means the server accepted none of the authentication methods
	// or the credentials provider gave up.
	ErrAuth = session.ErrAuth
)

// Options configures [Dial]. The zero value selects the defaults. Fields
// with a url tag can also be set from the query string of an sftp:// URL
// passed to fs.Open; the others only from Go code. Settings
// that use local keys or weaken host key checking (Agent, AgentSocket,
// IdentityFiles, KnownHosts, the accept-new and insecure policies) have no url tag, so a
// pasted link cannot use them.
//
// Secrets never appear here. Passwords and key passphrases come from
// fs.WithCredentials, or from the userinfo of the URL as a static fallback.
type Options struct {
	// User is the login name. The user part of the URL is the starting
	// value, so a query parameter or [WithUser] replaces it. When it is
	// empty, the credentials provider is asked for a user name. Query
	// parameter: user.
	User string `url:"user"`

	// Agent turns on public key authentication with the keys of the
	// ssh-agent, which the client offers first. The default is false: the
	// agent is never contacted. The socket is AgentSocket, or $SSH_AUTH_SOCK
	// when that is empty, read when [Dial] runs. An agent that cannot be
	// reached is skipped and named in the error if authentication fails; the
	// dial does not fail because of it. Go only: a URL must not make the
	// client offer the user's agent keys to a server.
	Agent bool

	// AgentSocket is the path of the ssh-agent's unix socket. Empty means
	// $SSH_AUTH_SOCK. It is used only when Agent is true; [WithAgentSocket]
	// sets both. Go only.
	AgentSocket string

	// IdentityFiles lists private key files to offer for public key
	// authentication, after the ssh-agent keys and the keys of the
	// credentials provider. The default is none: no file is read unless it is
	// named here, so the keys in ~/.ssh are never tried on their own. An
	// encrypted key's passphrase comes from the credentials provider (the
	// Password field, realm "key:<fingerprint>"; for a legacy PEM key that
	// does not store its public key in the clear, "key:<path>" of the file). A
	// file that cannot be read or decrypted is skipped and named in the error
	// if authentication fails. Go only: a URL must not choose which local
	// files are read.
	IdentityFiles []string

	// HostKeyPolicy decides what happens with the server's host key. The
	// default is known_hosts as the store, with the trust provider of the
	// credentials helper (if it has one) deciding about unknown and changed
	// keys, and trust on first use otherwise, as OpenSSH's accept-new does.
	// strict accepts only keys in known_hosts, accept-new always records an
	// unknown host and rejects a changed key, insecure checks nothing.
	// Fingerprints pinned with fs.TrustFingerprints are accepted first. A
	// file system pins the host key accepted on the first connect: a
	// reconnect that sees a different key fails with [ErrHostKey] (Changed)
	// without asking the trust provider or sending credentials. When the
	// known_hosts files decide (no [WithTrust] provider and no
	// HostKeyCallback), a key they mark @revoked is refused, also when it
	// was pinned or recorded earlier and on reconnect.
	// Query parameter: hostkey (default or strict); it refuses accept-new
	// and insecure, which only [WithHostKeyPolicy] and [WithInsecureHostKey]
	// set.
	HostKeyPolicy HostKeyPolicy `url:"hostkey"`

	// KnownHosts lists the known_hosts files that decide about host keys.
	// When empty, the default list applies. Its first file receives new and
	// changed keys: $SSH_KNOWN_HOSTS_FILE ([EnvKnownHostsFile]) when that
	// is set, otherwise ssh_known_hosts in fs.ConfigDir (or in the directory
	// of fs.WithConfigDir). It is created only when a key is recorded, and
	// for the hosts it lists it alone decides. ~/.ssh/known_hosts follows;
	// it is read but never created or written. A missing file is skipped.
	// When the list is set from Go (WithKnownHosts), the environment and the
	// config directory play no part: the first file is created if missing
	// and receives new and changed keys, and the others are only read; a
	// key listed in one of the others stays accepted after the user accepts
	// a changed key, so remove it there to revoke it.
	//
	// A host is looked up as the URL spells it, in ASCII lowercase, and with
	// or without one trailing dot, so a plain entry matches when written in
	// one of those forms and a hashed entry when hashed from one. New
	// entries are recorded lowercased without the dot. Go only: it has no
	// URL parameter.
	KnownHosts []string

	// HostKeyCallback replaces the host key policy, the known_hosts files
	// and the pins. A nil value means they apply; it never means
	// "insecure". Go only.
	HostKeyCallback ssh.HostKeyCallback

	// trust, from [WithTrust], decides about every host key and replaces
	// the known_hosts handling.
	trust fs.TrustProvider

	// pins are the fingerprints from fs.TrustFingerprints.
	pins []string

	// Dialer connects the TCP socket. Default: a [net.Dialer]. Go only.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

	// DialTimeout bounds TCP connect, SSH handshake, authentication and
	// the SFTP version exchange of one connection attempt. Default 15s.
	// Query parameter: dialtimeout.
	DialTimeout time.Duration `url:"dialtimeout"`

	// CallTimeout bounds each round of requests to the server (one stat,
	// one listing, one ReadAt, one chunk of ReadFile), whatever the
	// caller's context says. After two timeouts in a row the connection is
	// torn down and dialed again. Default 30s. Query parameter: timeout.
	CallTimeout time.Duration `url:"timeout"`

	// RetryTimeout bounds how long an operation keeps redialing and
	// retrying after the connection dies. Negative disables reconnects.
	// Default 1m. Query parameter: retrytimeout.
	RetryTimeout time.Duration `url:"retrytimeout"`

	// KeepAlive is the interval between keepalive requests that detect a
	// dead link. Negative disables them. Default 30s. Query parameter:
	// keepalive.
	KeepAlive time.Duration `url:"keepalive"`

	// MaxInFlight bounds the requests outstanding on the connection, which
	// is also the pipelining depth of one ReadAt. Default 32, at most 256.
	// Query parameter: maxinflight.
	MaxInFlight int `url:"maxinflight"`

	// ReadSize caps the bytes asked for in one READ request. The server's
	// limits lower it further, except that a server limit under 4096 bytes
	// is ignored. Default 262144 (256 KiB), at least 4096, at most 1 MiB;
	// 32768 against a server that announces no limits. Query parameter:
	// rsize.
	ReadSize int `url:"rsize"`

	// MaxOpenFiles bounds the files open at once. Open waits for a free
	// slot. A server limit on open handles lowers it. Default 64. Query
	// parameter: maxopen.
	MaxOpenFiles int `url:"maxopen"`

	// ReadAhead is the size in bytes of the buffer that serves sequential
	// Read calls, filled by one pipelined request per window. At most
	// 64 MiB. Negative turns it off. Default 1 MiB. Query parameter:
	// readahead.
	ReadAhead int64 `url:"readahead"`

	// MaxReadFile caps the size in bytes that ReadFile returns. Default
	// 256 MiB. Query parameter: maxreadfile.
	MaxReadFile int64 `url:"maxreadfile"`

	// MaxEntries caps the entries read from one directory listing. More
	// entries fail the listing. Default 100000, at most 2147483647.
	// Query parameter: maxentries.
	MaxEntries int `url:"maxentries"`

	// password is the static password from the URL userinfo, used when no
	// credentials provider is set.
	password string

	// agentSock is the agent socket to dial: AgentSocket, or else
	// $SSH_AUTH_SOCK, which [Dial] reads when Agent is set.
	agentSock string

	// appKnownHosts is the file of the default known_hosts list that
	// receives keys: $SSH_KNOWN_HOSTS_FILE, or ssh_known_hosts in the
	// config directory. Dial fills it; "" means none.
	appKnownHosts string

	// creds comes from fs.WithCredentials.
	creds fs.CredentialsProvider

	// log is built from fs.WithLogger; the nil Logger logs nothing.
	log logx.Logger

	// state reports connection state changes to the function of
	// fs.WithStateFunc; nil when there is none.
	state *statex.Reporter
}

// Option sets one or more fields of [Options]. Pass options to [Dial] or to
// fs.Open; as an fs.OpenOption an Option applies only to the kind "sftp".
// Options apply in the order given, after the URL. Credentials and the
// logger are not options of this package: pass fs.WithCredentials and
// fs.WithLogger.
type Option func(*Options)

// ApplyOpen implements fs.OpenOption.
func (o Option) ApplyOpen(c *fs.OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, "sftp")
}

// WithUser sets Options.User (URL parameter user).
func WithUser(name string) Option {
	return func(o *Options) { o.User = name }
}

// WithAgent sets Options.Agent: offer the keys of the ssh-agent at
// $SSH_AUTH_SOCK. It has no URL parameter.
func WithAgent() Option {
	return func(o *Options) { o.Agent = true }
}

// WithAgentSocket sets Options.AgentSocket to path and Options.Agent to
// true: offer the keys of the ssh-agent at that unix socket. It has no URL
// parameter.
func WithAgentSocket(path string) Option {
	return func(o *Options) { o.Agent, o.AgentSocket = true, path }
}

// WithIdentity appends path to Options.IdentityFiles: a private key file to
// offer. Each call adds one file, after those of earlier calls. It has no URL
// parameter.
func WithIdentity(path string) Option {
	return func(o *Options) { o.IdentityFiles = append(slices.Clone(o.IdentityFiles), path) }
}

// WithHostKeyPolicy sets Options.HostKeyPolicy (URL parameter hostkey).
// Unlike the URL, it accepts [HostKeyAcceptNew] and [HostKeyInsecure]; see
// [WithInsecureHostKey].
func WithHostKeyPolicy(p HostKeyPolicy) Option {
	return func(o *Options) { o.HostKeyPolicy = p }
}

// WithKnownHosts sets Options.KnownHosts. It has no URL parameter.
func WithKnownHosts(paths ...string) Option {
	return func(o *Options) { o.KnownHosts = slices.Clone(paths) }
}

// WithTrust makes p decide about every host key, instead of the known_hosts
// files: p.Trust runs for each key the server presents (after pins). Use
// [KnownHosts] to build a provider over a file and keep it for listing and
// removing entries. It overrides [WithKnownHosts] and the host key policy
// except [HostKeyInsecure]. It has no URL parameter.
func WithTrust(p fs.TrustProvider) Option {
	return func(o *Options) { o.trust = p }
}

// WithHostKeyCallback sets Options.HostKeyCallback. It has no URL parameter.
func WithHostKeyCallback(cb ssh.HostKeyCallback) Option {
	return func(o *Options) { o.HostKeyCallback = cb }
}

// WithInsecureHostKey sets Options.HostKeyPolicy to [HostKeyInsecure]: the
// server's host key is not checked, so anyone on the network path can
// impersonate the server and read the credentials. A warning goes to the
// logger on each connection. It has no URL parameter, so a pasted link
// cannot turn it on.
func WithInsecureHostKey() Option {
	return func(o *Options) { o.HostKeyPolicy = HostKeyInsecure }
}

// WithDialer sets Options.Dialer.
func WithDialer(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *Options) { o.Dialer = f }
}

// WithTimeouts sets DialTimeout, CallTimeout, RetryTimeout and KeepAlive
// (URL parameters dialtimeout, timeout, retrytimeout and keepalive). A zero
// argument leaves that field unchanged; for the last two a negative value
// disables the feature.
func WithTimeouts(dial, call, retry, keepAlive time.Duration) Option {
	return func(o *Options) {
		for _, v := range []struct {
			dst *time.Duration
			d   time.Duration
		}{{&o.DialTimeout, dial}, {&o.CallTimeout, call}, {&o.RetryTimeout, retry}, {&o.KeepAlive, keepAlive}} {
			if v.d != 0 {
				*v.dst = v.d
			}
		}
	}
}

// WithConnLimits sets MaxInFlight and MaxOpenFiles (URL parameters
// maxinflight and maxopen). A zero argument leaves that field unchanged.
func WithConnLimits(maxInFlight, maxOpenFiles int) Option {
	return func(o *Options) {
		if maxInFlight != 0 {
			o.MaxInFlight = maxInFlight
		}
		if maxOpenFiles != 0 {
			o.MaxOpenFiles = maxOpenFiles
		}
	}
}

// WithReadSize sets Options.ReadSize (URL parameter rsize).
func WithReadSize(n int) Option {
	return func(o *Options) { o.ReadSize = n }
}

// WithReadAhead sets Options.ReadAhead (URL parameter readahead).
func WithReadAhead(n int64) Option {
	return func(o *Options) { o.ReadAhead = n }
}

// WithMaxReadFile sets Options.MaxReadFile (URL parameter maxreadfile).
func WithMaxReadFile(n int64) Option {
	return func(o *Options) { o.MaxReadFile = n }
}

// WithMaxEntries sets Options.MaxEntries (URL parameter maxentries). Zero
// leaves the field as it was.
func WithMaxEntries(n int) Option {
	return func(o *Options) {
		if n != 0 {
			o.MaxEntries = n
		}
	}
}

// errInvalidOption wraps option errors so [errors.Is](err, fs.ErrInvalid)
// holds.
var errInvalidOption = fmt.Errorf("sftp: invalid option: %w", fs.ErrInvalid)

// resolved returns a copy of o with every default applied and every value
// checked. It is the only place where defaults are chosen.
func (o *Options) resolved() (Options, error) {
	r := *o
	for _, d := range []struct {
		name string
		v    *time.Duration
		def  time.Duration
	}{
		{"DialTimeout", &r.DialTimeout, DefaultDialTimeout},
		{"CallTimeout", &r.CallTimeout, DefaultCallTimeout},
	} {
		if *d.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, d.name)
		}
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	// A negative RetryTimeout or KeepAlive turns the feature off.
	if r.RetryTimeout == 0 {
		r.RetryTimeout = DefaultRetryTimeout
	}
	if r.KeepAlive == 0 {
		r.KeepAlive = DefaultKeepAlive
	}
	for _, n := range []struct {
		name string
		v    *int
		def  int
		max  int
	}{
		{"MaxInFlight", &r.MaxInFlight, DefaultMaxInFlight, maxInFlightLimit},
		{"ReadSize", &r.ReadSize, 0, maxReadSizeLimit},
		{"MaxOpenFiles", &r.MaxOpenFiles, DefaultMaxOpenFiles, 1 << 16},
		{"MaxEntries", &r.MaxEntries, DefaultMaxEntries, math.MaxInt32},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, n.name)
		}
		if *n.v > n.max {
			return r, fmt.Errorf("%w: %s %d exceeds %d", errInvalidOption, n.name, *n.v, n.max)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
	}
	if r.ReadSize != 0 && r.ReadSize < minReadSize {
		// A tiny read size splits every ReadAt into a huge number of
		// segments, each allocated up front.
		return r, fmt.Errorf("%w: ReadSize %d is below %d", errInvalidOption, r.ReadSize, minReadSize)
	}
	if r.ReadAhead == 0 {
		r.ReadAhead = DefaultReadAhead
	}
	if r.ReadAhead > maxReadAhead {
		return r, fmt.Errorf("%w: ReadAhead %d exceeds %d", errInvalidOption, r.ReadAhead, maxReadAhead)
	}
	if r.MaxReadFile < 0 {
		return r, fmt.Errorf("%w: MaxReadFile is negative", errInvalidOption)
	}
	if r.MaxReadFile == 0 {
		r.MaxReadFile = DefaultMaxReadFile
	}
	if r.HostKeyPolicy < HostKeyDefault || r.HostKeyPolicy > HostKeyInsecure {
		return r, fmt.Errorf("%w: unknown HostKeyPolicy %d", errInvalidOption, int(r.HostKeyPolicy))
	}
	if r.User == "" && r.creds == nil {
		return r, fmt.Errorf("%w: no user name (put it in the URL, or use WithUser or a credentials provider)", errInvalidOption)
	}
	return r, nil
}

// sessionConfig returns the session configuration for resolved options o
// and the server address addr (host:port).
func (o *Options) sessionConfig(addr, host string) session.Config {
	cfg := session.Config{
		Addr:            addr,
		User:            o.User,
		Kind:            "sftp",
		Host:            host,
		Dialer:          o.Dialer,
		DialTimeout:     o.DialTimeout,
		RetryTimeout:    max(o.RetryTimeout, 0),
		KeepAlive:       max(o.KeepAlive, 0),
		Policy:          o.HostKeyPolicy,
		HostKeyCallback: o.HostKeyCallback,
		Pins:            o.pins,
		Trust:           o.trustProvider(),
		Creds:           o.creds,
		Password:        o.password,
		IdentityFiles:   o.IdentityFiles,
		Agent:           o.Agent,
		AgentSock:       o.agentSock,
		Logger:          o.log,
	}
	if k, ok := o.creds.(fs.KeyProvider); ok {
		cfg.Keys = k
	}
	cfg.Client.MaxInFlight = o.MaxInFlight
	cfg.Client.MaxReadSize = o.ReadSize
	cfg.Client.MaxDirEntries = o.MaxEntries
	return cfg
}

// trustProvider returns the provider that decides about host keys: the one
// from [WithTrust], or known_hosts with the ask the policy selects.
func (o *Options) trustProvider() fs.TrustProvider {
	if o.trust != nil {
		return o.trust
	}
	var ask fs.TrustProvider
	switch o.HostKeyPolicy {
	case HostKeyStrict:
	case HostKeyAcceptNew:
		ask = AcceptNew
	default:
		ask = AcceptNew
		if tp, ok := o.creds.(fs.TrustProvider); ok {
			ask = tp
		}
	}
	if len(o.KnownHosts) == 0 {
		return session.NewDefaultKnownHosts(o.appKnownHosts, ask)
	}
	return session.NewKnownHosts(o.KnownHosts, ask)
}

// EnvKnownHostsFile names the environment variable that replaces the
// application's known_hosts file of the default list, which otherwise is
// ssh_known_hosts in fs.ConfigDir (or the directory of fs.WithConfigDir).
const EnvKnownHostsFile = "SSH_KNOWN_HOSTS_FILE"

// appKnownHosts returns the application's known_hosts file for the default
// list: $SSH_KNOWN_HOSTS_FILE when it is set, otherwise ssh_known_hosts in
// configDir, or "" when there is neither.
func appKnownHosts(configDir string) string {
	if p := os.Getenv(EnvKnownHostsFile); p != "" {
		return p
	}
	if configDir == "" {
		return ""
	}
	return filepath.Join(configDir, session.AppKnownHostsFile)
}

var errNoHost = errors.New("sftp: URL has no host")
