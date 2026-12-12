package smb

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Defaults and limits of [Options].
const (
	// DefaultDialTimeout is longer than the shared dial timeout (10s)
	// because it bounds more than the TCP connect: NEGOTIATE, the
	// SESSION_SETUP rounds and the first TREE_CONNECT all fall under it.
	DefaultDialTimeout = 15 * time.Second

	DefaultCallTimeout  = defaults.CallTimeout
	DefaultRetryTimeout = defaults.RetryTimeout
	DefaultKeepAlive    = defaults.KeepAlive
	DefaultMaxReadFile  = defaults.MaxReadFile
	DefaultMaxOpenFiles = defaults.MaxOpenFiles
	DefaultMaxEntries   = defaults.MaxEntries
	DefaultDirBuffer    = 64 << 10
	DefaultMaxInFlight  = 32
	DefaultReadSize     = 1 << 20
	DefaultReadAhead    = 1 << 20

	minDirBuffer   = 4 << 10
	maxDirBuffer   = 1 << 20
	maxInFlight    = 256
	maxOpenFiles   = 1 << 16
	minReadSize    = 64 << 10
	maxReadSize    = 8 << 20
	maxReadAheadSz = 64 << 20
	maxEntries     = 1 << 24

	// maxClientName is the NetBIOS name length limit.
	maxClientName = 15
)

// EncryptionMode says when requests are encrypted. It reads from the URL
// parameter encrypt as "auto", "on" or "off".
type EncryptionMode = session.EncryptionMode

// Encryption modes. Whatever the mode, the client encrypts what the server
// demands: every request of a session it marks as encrypted, and every
// request on a share that asks for it.
const (
	// EncryptAuto encrypts every request when the connection can: a user
	// login on SMB 3.0 or later with a cipher both sides support. Guest and
	// anonymous sessions, and SMB 2.x connections, stay in the clear. It is
	// the default.
	EncryptAuto = session.EncryptAuto

	// EncryptOn encrypts every request and fails the dial when that is not
	// possible.
	EncryptOn = session.EncryptOn

	// EncryptOff encrypts only what the server demands.
	EncryptOff = session.EncryptOff
)

// Options configures [Dial]. Fields with a url tag can also be set from the
// query string of an smb:// URL passed to [github.com/BeatGlow/fs.Open]; the
// others only from Go code.
//
// Secrets never appear here. Passwords come from
// [github.com/BeatGlow/fs.WithCredentials], or from the userinfo of the URL as
// a static fallback.
type Options struct {
	// User is the login name. The user part of the URL is the starting
	// value (smb://DOMAIN;user@host/share), so a query parameter or
	// [WithUser] replaces it. When it is empty the client tries an
	// anonymous login first, which sends no secret, and asks the
	// credentials provider if the server refuses it or, without
	// AllowUnsigned, if the server accepts it (an anonymous session is
	// unsigned). The name "guest" with an empty password asks for the
	// server's guest account, which also needs AllowUnsigned; so does any
	// login with an empty password. Query
	// parameter: user.
	User string `url:"user"`

	// Domain is the account domain or workgroup. The DOMAIN; prefix of the
	// URL's user is the starting value; a Domain from the credentials
	// provider wins over both. Default: empty, which most servers accept
	// for local accounts. Query parameter: domain.
	Domain string `url:"domain"`

	// Dialects lists the dialects to offer: any of 2.0.2, 2.1, 3.0, 3.0.2
	// and 3.1.1, or "all" for every dialect this release implements,
	// including the 2.x ones, which cannot encrypt and make the client log a
	// warning. "all" may be combined with versions; duplicates are ignored.
	// Default: 3.0, 3.0.2 and 3.1.1. Once anything is listed the default is
	// not added, so "2.1" offers only 2.1. Query parameter: vers
	// (comma-separated or repeated).
	Dialects []string `url:"vers"`

	// RequireSigning also makes the client announce that it requires
	// signing in SESSION_SETUP. Since sessions must be signed unless
	// AllowUnsigned is set, it adds only that announcement; it conflicts
	// with AllowUnsigned. Default false. Query parameter: sign.
	RequireSigning bool `url:"sign"`

	// AllowUnsigned lets the client use anonymous and guest sessions,
	// logins with an empty password (whose keys anyone on the network can
	// compute), and any session the server does not sign. They cannot be
	// told from a spoofed server's, which can serve tampered files, so
	// they are refused by default: an anonymous login that succeeds counts
	// as refused and the credentials provider is asked, and without one
	// Dial fails with [ErrUnsigned]. Set it for servers that only offer
	// guest access. An FS opened with it may log in again anonymously
	// after a reconnect to another server (see [ErrServerChanged]).
	// Default false. Query parameter: unsigned.
	AllowUnsigned bool `url:"unsigned"`

	// Encryption says when requests are encrypted. The default,
	// [EncryptAuto], encrypts whenever the connection can. [EncryptOn]
	// fails the dial when it cannot: that needs SMB 3.0 or later, a cipher
	// both sides support, and a user login with a password, since guest
	// and anonymous sessions have no key and an empty password gives one
	// that anyone on the network can compute. [EncryptOff] encrypts only
	// what the server demands, per session or per share. Query parameter:
	// encrypt (auto, on or off).
	Encryption EncryptionMode `url:"encrypt"`

	// ClientName is the workstation name sent in the NTLM login, at most
	// 15 characters. Default: the host name up to its first dot, upper
	// case. Query parameter: client.
	ClientName string `url:"client"`

	// HiddenShares lists, in the share list of a URL without a share,
	// the shares that servers mark as hidden or administrative: names
	// ending in "$" (C$, ADMIN$, private ones such as backup$) and shares
	// with the special flag. It filters the listing only and is no access
	// control: a share named in a path opens whether or not it is listed.
	// Default false. Query parameter: hidden.
	HiddenShares bool `url:"hidden"`

	// DialTimeout bounds TCP connect, negotiation and login, the calls to
	// the credentials provider included: a provider that prompts a person
	// must answer within it. Default 15s. Query parameter: dialtimeout.
	DialTimeout time.Duration `url:"dialtimeout"`

	// CallTimeout bounds the wait for each response, whatever the
	// caller's context says. A request the server reports as pending
	// (STATUS_PENDING) gets eight times as long from that report. A
	// request that times out is cancelled on the server. Default 30s.
	// Query parameter: timeout.
	CallTimeout time.Duration `url:"timeout"`

	// RetryTimeout bounds how long an operation keeps redialing and
	// retrying after the connection is lost. Negative disables
	// reconnects. Default 1m. Query parameter: retrytimeout.
	RetryTimeout time.Duration `url:"retrytimeout"`

	// KeepAlive is the interval between ECHO requests that detect a dead
	// link while the connection is idle. Negative disables them. Default
	// 30s. Query parameter: keepalive.
	KeepAlive time.Duration `url:"keepalive"`

	// MaxInFlight bounds the requests waiting for responses at once, which
	// is also the pipelining depth of one ReadAt. Default 32, at most 256.
	// Query parameter: maxinflight.
	MaxInFlight int `url:"maxinflight"`

	// MaxOpenFiles bounds the files open at once. Open waits for a free
	// slot. Default 64, at most 65536. Query parameter: maxopen.
	MaxOpenFiles int `url:"maxopen"`

	// ReadSize caps the bytes asked for in one READ request. The server's
	// MaxReadSize lowers it, and so does a server without multi-credit
	// support, to 64 KiB. Default 1 MiB, from 64 KiB to 8 MiB. Query
	// parameter: rsize.
	ReadSize int `url:"rsize"`

	// ReadAhead is the size in bytes of the buffer that serves sequential
	// Read calls, filled by one pipelined ReadAt. Negative turns it off.
	// Default 1 MiB, at most 64 MiB. Query parameter: readahead.
	ReadAhead int64 `url:"readahead"`

	// DirBuffer is the output buffer size in bytes of one directory
	// query. The server's MaxTransactSize lowers it. Default 65536, from
	// 4096 to 1048576. Query parameter: dirbuf.
	DirBuffer int `url:"dirbuf"`

	// MaxReadFile caps the size in bytes that ReadFile returns. Default
	// 256 MiB. Query parameter: maxreadfile.
	MaxReadFile int64 `url:"maxreadfile"`

	// MaxEntries bounds the entries the server may send for one directory
	// listing, the ones the client skips included; a longer listing fails
	// with an error that matches [io/fs.ErrInvalid]. Independently, the
	// names of one listing may take at most 16 MiB with a fixed overhead
	// per entry.
	// Default 100000, at most 16777216. Query parameter: maxentries.
	MaxEntries int `url:"maxentries"`

	// Dialer connects the TCP socket. Default: a [net.Dialer]. Go only.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

	// password is the static password from the URL userinfo, used when no
	// credentials provider is set.
	password    string
	hasPassword bool

	// creds comes from [github.com/BeatGlow/fs.WithCredentials].
	creds fs.CredentialsProvider

	// log is built from [github.com/BeatGlow/fs.WithLogger]; the nil Logger logs
	// nothing.
	log logx.Logger

	// state reports connection state changes; it comes from
	// [github.com/BeatGlow/fs.WithStateFunc] and is nil without it.
	state *statex.Reporter
}

// Option sets one or more fields of [Options]. Pass options to [Dial] or to
// [github.com/BeatGlow/fs.Open]; as an [github.com/BeatGlow/fs.OpenOption] an
// Option applies only to the kind "smb". Options apply in the order given,
// after the URL. Credentials and the logger are not options of this package:
// pass [github.com/BeatGlow/fs.WithCredentials] and
// [github.com/BeatGlow/fs.WithLogger].
type Option func(*Options)

// ApplyOpen implements [github.com/BeatGlow/fs.OpenOption].
func (o Option) ApplyOpen(c *fs.OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, kind)
}

// WithUser sets Options.User and Options.Domain (URL parameters user and
// domain). An empty domain leaves Domain unchanged.
func WithUser(user, domain string) Option {
	return func(o *Options) {
		o.User = user
		if domain != "" {
			o.Domain = domain
		}
	}
}

// WithDialects appends dialects to Options.Dialects (URL parameter vers): the
// URL's versions come first, then those of each call in the order given. It
// accepts "all" for every dialect this release implements. Without arguments
// it changes nothing, and the default of 3.0, 3.0.2 and 3.1.1 applies as long
// as nothing else is listed.
func WithDialects(dialects ...string) Option {
	return func(o *Options) { o.Dialects = append(slices.Clone(o.Dialects), dialects...) }
}

// WithRequireSigning sets Options.RequireSigning (URL parameter sign).
func WithRequireSigning() Option {
	return func(o *Options) { o.RequireSigning = true }
}

// WithAllowUnsigned sets Options.AllowUnsigned (URL parameter unsigned).
func WithAllowUnsigned() Option {
	return func(o *Options) { o.AllowUnsigned = true }
}

// WithHiddenShares sets Options.HiddenShares (URL parameter hidden).
func WithHiddenShares() Option {
	return func(o *Options) { o.HiddenShares = true }
}

// WithEncryption sets Options.Encryption (URL parameter encrypt).
func WithEncryption(m EncryptionMode) Option {
	return func(o *Options) { o.Encryption = m }
}

// WithClientName sets Options.ClientName (URL parameter client).
func WithClientName(name string) Option {
	return func(o *Options) { o.ClientName = name }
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

// WithDirBuffer sets Options.DirBuffer (URL parameter dirbuf).
func WithDirBuffer(n int) Option {
	return func(o *Options) { o.DirBuffer = n }
}

// WithMaxReadFile sets Options.MaxReadFile (URL parameter maxreadfile).
func WithMaxReadFile(n int64) Option {
	return func(o *Options) { o.MaxReadFile = n }
}

// WithMaxEntries sets Options.MaxEntries (URL parameter maxentries).
func WithMaxEntries(n int) Option {
	return func(o *Options) { o.MaxEntries = n }
}

// WithDialer sets Options.Dialer.
func WithDialer(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *Options) { o.Dialer = f }
}

// errInvalidOption wraps option errors so [errors.Is](err, [io/fs.ErrInvalid])
// holds.
var errInvalidOption = fmt.Errorf("smb: invalid option: %w", fs.ErrInvalid)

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
	if r.DirBuffer == 0 {
		r.DirBuffer = DefaultDirBuffer
	}
	if r.DirBuffer < minDirBuffer || r.DirBuffer > maxDirBuffer {
		return r, fmt.Errorf("%w: DirBuffer %d is outside %d to %d", errInvalidOption, r.DirBuffer, minDirBuffer, maxDirBuffer)
	}
	for _, l := range []struct {
		name     string
		v        *int
		def, min int
		max      int
	}{
		{"MaxInFlight", &r.MaxInFlight, DefaultMaxInFlight, 1, maxInFlight},
		{"MaxOpenFiles", &r.MaxOpenFiles, DefaultMaxOpenFiles, 1, maxOpenFiles},
		{"ReadSize", &r.ReadSize, DefaultReadSize, minReadSize, maxReadSize},
		{"MaxEntries", &r.MaxEntries, DefaultMaxEntries, 1, maxEntries},
	} {
		if *l.v == 0 {
			*l.v = l.def
		}
		if *l.v < l.min || *l.v > l.max {
			return r, fmt.Errorf("%w: %s %d is outside %d to %d", errInvalidOption, l.name, *l.v, l.min, l.max)
		}
	}
	if r.ReadAhead == 0 {
		r.ReadAhead = DefaultReadAhead
	}
	if r.ReadAhead > maxReadAheadSz {
		return r, fmt.Errorf("%w: ReadAhead %d exceeds %d", errInvalidOption, r.ReadAhead, maxReadAheadSz)
	}
	if r.MaxReadFile < 0 {
		return r, fmt.Errorf("%w: MaxReadFile is negative", errInvalidOption)
	}
	if r.MaxReadFile == 0 {
		r.MaxReadFile = DefaultMaxReadFile
	}
	if _, err := r.dialects(); err != nil {
		return r, err
	}
	if r.ClientName == "" {
		r.ClientName = defaultClientName()
	}
	if len(r.ClientName) > maxClientName || strings.ContainsAny(r.ClientName, `\/:*?"<>|. `) {
		return r, fmt.Errorf("%w: ClientName %q is not a NetBIOS name of at most %d characters", errInvalidOption, r.ClientName, maxClientName)
	}
	if r.RequireSigning && r.AllowUnsigned {
		return r, fmt.Errorf("%w: RequireSigning and AllowUnsigned contradict each other", errInvalidOption)
	}
	if strings.ContainsAny(r.User+r.Domain, "\x00") {
		return r, fmt.Errorf("%w: NUL in user or domain", errInvalidOption)
	}
	return r, nil
}

// defaultDialects is what the client offers when Options.Dialects is empty.
// SMB 2.x has no encryption, so it is opt-in (vers=all or a 2.x version).
var defaultDialects = []wire.Dialect{wire.Dialect300, wire.Dialect302, wire.Dialect311}

// dialects parses Options.Dialects.
func (o *Options) dialects() ([]wire.Dialect, error) {
	if len(o.Dialects) == 0 {
		return defaultDialects, nil
	}
	var out []wire.Dialect
	for _, s := range o.Dialects {
		if strings.EqualFold(strings.TrimSpace(s), "all") {
			out = append(out, session.AllDialects...)
			continue
		}
		d, ok := parseDialect(s)
		if !ok {
			return nil, fmt.Errorf("%w: unknown dialect %q (want all, 2.0.2, 2.1, 3.0, 3.0.2 or 3.1.1)", errInvalidOption, s)
		}
		out = append(out, d)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func parseDialect(s string) (wire.Dialect, bool) {
	for _, d := range session.AllDialects {
		if d.String() == strings.TrimSpace(s) {
			return d, true
		}
	}
	return 0, false
}

// defaultClientName is the host name up to its first dot, upper case and
// cut to 15 characters, or "BEATGLOW" when it has none that fits.
func defaultClientName() string {
	h, err := os.Hostname()
	if err != nil {
		return workstation
	}
	h, _, _ = strings.Cut(h, ".")
	h = strings.ToUpper(h)
	if len(h) > maxClientName {
		h = h[:maxClientName]
	}
	if h == "" || strings.ContainsAny(h, `\/:*?"<>| `) {
		return workstation
	}
	return h
}
