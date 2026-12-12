package ftp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/portrange"
	"github.com/BeatGlow/fs/internal/statex"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultPort         = "21"
	DefaultImplicitPort = "990"

	DefaultAnonymousPassword = "anonymous@"

	// Timeout defaults. Call, Retry and KeepAlive are the shared ones.
	// Dial and Data differ on purpose: a connect, greeting and optional
	// AUTH TLS round trip needs more than the shared 10s on slow servers,
	// and a data connection that sends nothing for 15s is better
	// restarted than waited on for the shared 30s stall.
	DefaultDialTimeout  = 15 * time.Second
	DefaultCallTimeout  = defaults.CallTimeout
	DefaultDataTimeout  = 15 * time.Second
	DefaultRetryTimeout = defaults.RetryTimeout
	DefaultKeepAlive    = defaults.KeepAlive
	DefaultMaxIdle      = time.Minute
	DefaultStreamIdle   = 10 * time.Second

	// DefaultListTimeout is not in internal/defaults: no other protocol
	// reads whole listings through a data connection. It is generous
	// because a listing of MaxDirEntries entries is megabytes on a slow
	// link, and still ends a server that sends a byte at a time.
	DefaultListTimeout = 5 * time.Minute

	DefaultMaxConns = 4

	// Shared limits.
	DefaultMaxDirEntries       = defaults.MaxEntries
	DefaultMaxReadFile   int64 = defaults.MaxReadFile
	DefaultMaxOpenFiles        = defaults.MaxOpenFiles

	// Limits that follow from FTP itself stay here: listing bytes, reply
	// lines, and the read strategy.
	DefaultMaxListBytes  = 64 << 20
	DefaultMaxReplyLines = 256
	DefaultSkipThreshold = 256 << 10
	DefaultSmallFile     = 1 << 20
)

// Upper bounds of the options that have one.
const (
	maxMaxConns      = 32
	maxMaxOpenFiles  = 1 << 16
	maxSmallFile     = 16 << 20
	maxMaxReplyLines = 1 << 16
)

// TLSMode selects how the connection is secured. It reads from the URL
// parameter tls as "none", "prefer", "explicit", "required" or "implicit".
type TLSMode int

// TLS modes.
const (
	// TLSDefault is [TLSPrefer] for ftp:// URLs and [TLSImplicit] for ftps:// URLs.
	TLSDefault TLSMode = iota

	// TLSNone never uses TLS. It is also the opt-in to sending a password
	// over plain text, with a logged warning.
	TLSNone

	// TLSPrefer upgrades with AUTH TLS (RFC 4217) when the server lists it
	// in FEAT, and stays in plain text when it does not or refuses AUTH.
	// A password login needs TLS: when the server offers none, refuses AUTH
	// or an attacker removes it from the FEAT reply, the login fails with
	// [ErrPlainLogin] before USER is sent (FEAT, AUTH and HOST may have
	// been). TLSNone
	// opts in to plain-text passwords. An anonymous login goes on in plain
	// text with a warning when TLS fails (a certificate that doesn't
	// verify, or TLS data connections that can't be made), and later logins
	// skip TLS. Once an encrypted password login, or an anonymous one with
	// a protected transfer, has worked, later connections must use TLS
	// too (as in [TLSExplicit]), so a later strip is an error and not a
	// downgrade. For a mirror whose nodes differ, some offering TLS and some
	// not, that means connections to a node without TLS fail once TLS has
	// worked on another. [Options.RequireTLS] forbids the anonymous
	// fallback.
	TLSPrefer

	// TLSExplicit always sends AUTH TLS and fails if the server refuses.
	TLSExplicit

	// TLSRequired is [TLSExplicit] under another name.
	TLSRequired

	// TLSImplicit starts TLS with the first byte (implicit FTPS, port 990
	// by default). It is the only mode of ftps:// URLs.
	TLSImplicit
)

var tlsModeNames = []string{"", "none", "prefer", "explicit", "required", "implicit"}

// String returns the URL form of m.
func (m TLSMode) String() string {
	if m < 0 || int(m) >= len(tlsModeNames) {
		return fmt.Sprintf("TLSMode(%d)", int(m))
	}
	if m == TLSDefault {
		return "default"
	}
	return tlsModeNames[m]
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (m *TLSMode) UnmarshalText(b []byte) error {
	s := strings.ToLower(string(b))
	for i, n := range tlsModeNames {
		if i > 0 && n == s {
			*m = TLSMode(i)
			return nil
		}
	}
	return fmt.Errorf("unknown TLS mode %q (want none, prefer, explicit, required or implicit)", s)
}

// TLSVersion is a TLS protocol version such as [tls.VersionTLS12]. It reads
// from the URL parameter tlsmax as "1.2" or "1.3".
type TLSVersion uint16

// UnmarshalText implements encoding.TextUnmarshaler.
func (v *TLSVersion) UnmarshalText(b []byte) error {
	switch string(b) {
	case "1.2":
		*v = tls.VersionTLS12
	case "1.3":
		*v = tls.VersionTLS13
	default:
		return fmt.Errorf("unknown TLS version %q (want 1.2 or 1.3)", b)
	}
	return nil
}

// PassiveAddressPolicy chooses the data host of a PASV reply. It reads from
// the URL parameter pasvaddr as "control" or "server".
type PassiveAddressPolicy int

// Passive address policies.
const (
	// PassiveControl dials the control connection's peer, whatever address
	// the PASV reply names. Servers behind NAT report their private
	// address, and a foreign address could make the client attack a third
	// host (RFC 2577 §3). It is the default.
	PassiveControl PassiveAddressPolicy = iota

	// PassiveServer dials the address in the PASV reply. An address other
	// than the control peer's also needs AllowForeignPassive.
	PassiveServer
)

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *PassiveAddressPolicy) UnmarshalText(b []byte) error {
	switch strings.ToLower(string(b)) {
	case "control":
		*p = PassiveControl
	case "server":
		*p = PassiveServer
	default:
		return fmt.Errorf("unknown passive address policy %q (want control or server)", b)
	}
	return nil
}

// PortRange is an inclusive range of local ports, for [Options.Ports]. In a
// URL it is written "start-end", or a single port.
type PortRange = portrange.Range

// Options configures [Dial]. The zero value selects the defaults. Fields with
// a url tag can also be set from the query string of an ftp:// or ftps://
// URL passed to fs.Open; the others only from Go code.
//
// Secrets never appear here. Passwords come from fs.WithCredentials, or from
// the userinfo of the URL as a static fallback.
type Options struct {
	// User is the login name. The user part of the URL is the starting
	// value. Empty means an anonymous login (USER anonymous). The names
	// "anonymous" and "ftp", in any letter case, are anonymous logins too:
	// a password given with them is ignored and AnonymousPassword is sent
	// instead. Query parameter: user.
	User string `url:"user"`

	// AnonymousPassword is sent as PASS for anonymous logins, by convention
	// an e-mail address. Default "anonymous@". Query parameter: anonpass.
	AnonymousPassword string `url:"anonpass"`

	// TLS selects the security mode; see [TLSMode]. Default prefer for
	// ftp:// and implicit for ftps://, which accepts no other mode. Query
	// parameter: tls.
	TLS TLSMode `url:"tls"`

	// RequireTLS makes any login over plain text an error ([ErrPlainLogin]),
	// anonymous logins included: they may not fall back to plain text
	// when TLS fails, and tls=none fails to log in. Without it, a
	// password login over plain text fails unless TLS is tls=none, and an
	// anonymous login may fall back. Default false. Query parameter:
	// requiretls.
	RequireTLS bool `url:"requiretls"`

	// TLSConfig is the base TLS configuration. MinVersion is raised to TLS
	// 1.2 (RFC 8996); ServerName defaults to the URL host; each control
	// connection gets its own session cache, so that its data connections
	// resume its TLS session. Default: system roots or fs.WithRootCAs, with
	// pins from fs.TrustFingerprints and the trust provider of the
	// credentials helper. Go only.
	TLSConfig *tls.Config

	// TLSMaxVersion caps the TLS version, for servers that can't resume
	// TLS 1.3 sessions on data connections. Default no cap. Query
	// parameter: tlsmax ("1.2" or "1.3").
	TLSMaxVersion TLSVersion `url:"tlsmax"`

	// DisableEPSV skips EPSV (RFC 2428) and uses PASV. Default false.
	// Query parameter: noepsv.
	DisableEPSV bool `url:"noepsv"`

	// PassiveAddress chooses the data host for PASV replies; see
	// [PassiveAddressPolicy]. Default control. Query parameter: pasvaddr.
	PassiveAddress PassiveAddressPolicy `url:"pasvaddr"`

	// AllowForeignPassive lets a PASV reply send data connections to an
	// address other than the control peer's, with PassiveAddress server.
	// Default false. Query parameter: foreignpasv.
	AllowForeignPassive bool `url:"foreignpasv"`

	// Active uses active mode: the client listens and the server connects
	// to it (PORT, or EPRT over IPv6). It is for servers or firewalls where
	// passive mode fails, and needs the server to reach the client. Only
	// connections from the control peer's address are accepted. Default
	// false. Query parameter: active.
	Active bool `url:"active"`

	// Ports are the local ports to use where the client must listen, such
	// as for active mode data connections. Empty lets the system choose. A
	// port in use is skipped. [WithPort] and [WithPortRange] add to the
	// list. Query parameter: ports, comma-separated single ports and
	// ranges, as in ports=1234,5000-6000.
	Ports []PortRange `url:"ports"`

	// ActiveAddress is the address announced in PORT or EPRT, for a client
	// behind NAT. It must be an IP address. Default: the local address of
	// the control connection. Query parameter: activeaddr.
	ActiveAddress string `url:"activeaddr"`

	// DisableMLSD lists directories with LIST and never sends MLSD or MLST
	// (RFC 3659). Default false. Query parameter: nomlsd.
	DisableMLSD bool `url:"nomlsd"`

	// DisableUTF8 skips OPTS UTF8 ON (RFC 2640). Default false. Query
	// parameter: noutf8.
	DisableUTF8 bool `url:"noutf8"`

	// Dialer connects TCP sockets, control and data. Default: a
	// [net.Dialer]. Go only.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

	// DialTimeout bounds the TCP connect, TLS handshake, greeting and login
	// of one control connection, the calls to the credentials provider
	// included (it is asked only once the server wants a password): a
	// provider that prompts a person must answer within it. Default 15s.
	// Query parameter: dialtimeout.
	DialTimeout time.Duration `url:"dialtimeout"`

	// CallTimeout bounds each control command and its reply. Default 30s.
	// Query parameter: timeout.
	CallTimeout time.Duration `url:"timeout"`

	// DataTimeout bounds opening one data connection (passive reply,
	// connect, TLS) and each read from it. Default 15s. Query parameter:
	// datatimeout.
	DataTimeout time.Duration `url:"datatimeout"`

	// ListTimeout bounds one whole directory read: the listing, its
	// retries on fresh connections and the probes of entries without a
	// type. DataTimeout only bounds each read, so without it a server that
	// sends a byte every few seconds could hold a listing for days. When
	// the listing is complete and only the probes run out of time, the
	// entries still unresolved are returned as plain files. It also bounds
	// the parent listing that Stat reads on a server without MLST.
	// Default 5m. Query parameter: listtimeout.
	ListTimeout time.Duration `url:"listtimeout"`

	// RetryTimeout bounds the time one idempotent operation (a listing, a
	// stat, the start of a read) keeps retrying on fresh connections after
	// a lost connection or a transient reply (421, 425, 426, 450, 451).
	// Default 1m; negative disables retries. Query parameter: retrytimeout.
	RetryTimeout time.Duration `url:"retrytimeout"`

	// KeepAlive is how long a pooled connection may sit idle before it is
	// tested with NOOP on reuse. Default 30s; negative disables. Query
	// parameter: keepalive.
	KeepAlive time.Duration `url:"keepalive"`

	// MaxIdle closes pooled connections idle for longer, since servers drop
	// idle logins. Default 1m. Query parameter: maxidle.
	MaxIdle time.Duration `url:"maxidle"`

	// StreamIdle ends a file's open transfer when it has not been read
	// for this long, returning its connection to the pool; the next read
	// restarts with REST. Default 10s. Query parameter: streamidle.
	StreamIdle time.Duration `url:"streamidle"`

	// MaxConns bounds the control connections open at once, idle ones
	// included. Each open transfer holds one. Default 4, at most 32.
	// Lowered automatically when the server refuses a login for having too
	// many. Query parameter: maxconns.
	MaxConns int `url:"maxconns"`

	// MaxOpenFiles bounds the regular files open at once. Open waits for
	// a free slot until its context ends; Close of the file frees the
	// slot. A directory holds none. An open file holds no connection
	// until it is read, so this is not [Options.MaxConns]. Default 64,
	// at most 65536. Query parameter: maxopen.
	MaxOpenFiles int `url:"maxopen"`

	// MaxListBytes bounds the data of one listing, in bytes. Default 64
	// MiB. Query parameter: maxlistbytes.
	MaxListBytes int64 `url:"maxlistbytes"`

	// MaxDirEntries bounds the entries of one directory. Default 100000.
	// Query parameter: maxentries.
	MaxDirEntries int `url:"maxentries"`

	// MaxReplyLines bounds the lines of one control reply. Default 256.
	// Query parameter: maxreplylines.
	MaxReplyLines int `url:"maxreplylines"`

	// SkipThreshold is the largest forward gap, in bytes, that a read
	// skips by reading and discarding instead of starting a new transfer.
	// Default 256 KiB. Query parameter: skip.
	SkipThreshold int64 `url:"skip"`

	// SmallFile is the size in bytes up to which a file is read whole on
	// first use and served from memory. Default 1 MiB, at most 16 MiB;
	// negative disables. Query parameter: smallfile.
	SmallFile int64 `url:"smallfile"`

	// MaxReadFile caps the size in bytes that ReadFile returns. Default 256
	// MiB. Query parameter: maxreadfile.
	MaxReadFile int64 `url:"maxreadfile"`

	// password is the static password from the URL userinfo, used when no
	// credentials provider answers.
	password string

	// creds comes from fs.WithCredentials.
	creds fs.CredentialsProvider

	// implicit records an ftps:// URL.
	implicit bool

	// state reports connection state changes to the function of
	// fs.WithStateFunc; nil when there is none.
	state *statex.Reporter

	// activeAddr is ActiveAddress, parsed.
	activeAddr netip.Addr

	// log is built from fs.WithLogger; the nil Logger logs nothing.
	log logx.Logger
}

// Option sets one or more fields of [Options]. Pass options to [Dial] or to
// fs.Open; as an fs.OpenOption an Option applies to the kinds "ftp" and
// "ftps". Options apply in the order given, after the URL. Credentials and
// the logger are not options of this package: pass fs.WithCredentials and
// fs.WithLogger.
type Option func(*Options)

// ApplyOpen implements fs.OpenOption.
func (o Option) ApplyOpen(c *fs.OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, "ftp", "ftps")
}

// WithUser sets Options.User (URL parameter user).
func WithUser(name string) Option {
	return func(o *Options) { o.User = name }
}

// WithAnonymousPassword sets Options.AnonymousPassword (URL parameter
// anonpass).
func WithAnonymousPassword(pw string) Option {
	return func(o *Options) { o.AnonymousPassword = pw }
}

// WithTLS sets Options.TLS (URL parameter tls).
func WithTLS(m TLSMode) Option {
	return func(o *Options) { o.TLS = m }
}

// WithRequireTLS sets Options.RequireTLS (URL parameter requiretls).
func WithRequireTLS(on bool) Option {
	return func(o *Options) { o.RequireTLS = on }
}

// WithTLSConfig sets Options.TLSConfig. It has no URL parameter.
func WithTLSConfig(c *tls.Config) Option {
	return func(o *Options) { o.TLSConfig = c }
}

// WithTLSMaxVersion sets Options.TLSMaxVersion (URL parameter tlsmax).
func WithTLSMaxVersion(v uint16) Option {
	return func(o *Options) { o.TLSMaxVersion = TLSVersion(v) }
}

// WithPassive sets DisableEPSV, PassiveAddress and AllowForeignPassive (URL
// parameters noepsv, pasvaddr and foreignpasv).
func WithPassive(disableEPSV bool, policy PassiveAddressPolicy, allowForeign bool) Option {
	return func(o *Options) {
		o.DisableEPSV, o.PassiveAddress, o.AllowForeignPassive = disableEPSV, policy, allowForeign
	}
}

// WithActive sets Options.Active and Options.ActiveAddress (URL parameters
// active and activeaddr). An invalid address makes [Dial] fail; "" announces
// the control connection's local address.
func WithActive(on bool, announce string) Option {
	return func(o *Options) { o.Active, o.ActiveAddress = on, announce }
}

// WithPort adds port to Options.Ports (URL parameter ports, as in
// ports=1234). Each call adds; the ports from the URL are kept.
func WithPort(port uint16) Option {
	return WithPortRange(port, port)
}

// WithPortRange adds the ports from start to end, both included, to
// Options.Ports (URL parameter ports, as in ports=5000-6000). Each call
// adds; the ports from the URL are kept. Port 0 makes [Dial] fail.
func WithPortRange(start, end uint16) Option {
	return func(o *Options) {
		r, err := portrange.New(start, end)
		if err != nil {
			r = PortRange{} // Start 0: rejected by resolved
		}
		o.Ports = append(o.Ports, r)
	}
}

// WithListing sets DisableMLSD and DisableUTF8 (URL parameters nomlsd and
// noutf8).
func WithListing(disableMLSD, disableUTF8 bool) Option {
	return func(o *Options) { o.DisableMLSD, o.DisableUTF8 = disableMLSD, disableUTF8 }
}

// WithDialer sets Options.Dialer. It has no URL parameter.
func WithDialer(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *Options) { o.Dialer = f }
}

// WithTimeouts sets DialTimeout, CallTimeout, DataTimeout and RetryTimeout
// (URL parameters dialtimeout, timeout, datatimeout and retrytimeout). A
// zero argument leaves that field unchanged; a negative retry disables
// retries.
func WithTimeouts(dial, call, data, retry time.Duration) Option {
	return func(o *Options) {
		setDurations(
			durationArg{&o.DialTimeout, dial}, durationArg{&o.CallTimeout, call},
			durationArg{&o.DataTimeout, data}, durationArg{&o.RetryTimeout, retry},
		)
	}
}

// WithListTimeout sets Options.ListTimeout (URL parameter listtimeout). A
// zero argument leaves the value unchanged.
func WithListTimeout(d time.Duration) Option {
	return func(o *Options) { setDurations(durationArg{&o.ListTimeout, d}) }
}

// WithIdle sets KeepAlive, MaxIdle and StreamIdle (URL parameters
// keepalive, maxidle and streamidle). A zero argument leaves that field
// unchanged; a negative keepAlive disables the NOOP test.
func WithIdle(keepAlive, maxIdle, streamIdle time.Duration) Option {
	return func(o *Options) {
		setDurations(
			durationArg{&o.KeepAlive, keepAlive}, durationArg{&o.MaxIdle, maxIdle},
			durationArg{&o.StreamIdle, streamIdle},
		)
	}
}

// WithMaxConns sets Options.MaxConns (URL parameter maxconns).
func WithMaxConns(n int) Option {
	return func(o *Options) { o.MaxConns = n }
}

// WithMaxOpenFiles sets Options.MaxOpenFiles (URL parameter maxopen). Zero
// leaves the field unchanged.
func WithMaxOpenFiles(n int) Option {
	return func(o *Options) {
		if n != 0 {
			o.MaxOpenFiles = n
		}
	}
}

// WithLimits sets MaxListBytes, MaxDirEntries, MaxReplyLines and
// MaxReadFile (URL parameters maxlistbytes, maxentries, maxreplylines and
// maxreadfile). A zero argument leaves that field unchanged.
func WithLimits(maxListBytes int64, maxDirEntries, maxReplyLines int, maxReadFile int64) Option {
	return func(o *Options) {
		if maxListBytes != 0 {
			o.MaxListBytes = maxListBytes
		}
		if maxDirEntries != 0 {
			o.MaxDirEntries = maxDirEntries
		}
		if maxReplyLines != 0 {
			o.MaxReplyLines = maxReplyLines
		}
		if maxReadFile != 0 {
			o.MaxReadFile = maxReadFile
		}
	}
}

// WithReads sets SkipThreshold and SmallFile (URL parameters skip and
// smallfile). A zero argument leaves that field unchanged; a negative
// smallFile disables the cache.
func WithReads(skipThreshold, smallFile int64) Option {
	return func(o *Options) {
		if skipThreshold != 0 {
			o.SkipThreshold = skipThreshold
		}
		if smallFile != 0 {
			o.SmallFile = smallFile
		}
	}
}

type durationArg struct {
	dst *time.Duration
	v   time.Duration
}

func setDurations(args ...durationArg) {
	for _, a := range args {
		if a.v != 0 {
			*a.dst = a.v
		}
	}
}

// errInvalidOption wraps option errors so [errors.Is](err, [io/fs.ErrInvalid])
// holds.
var errInvalidOption = fmt.Errorf("ftp: invalid option: %w", fs.ErrInvalid)

// resolved returns a copy of o with every default applied and every value
// checked. It is the only place where defaults are chosen.
func (o *Options) resolved() (Options, error) {
	r := *o
	switch {
	case r.implicit && r.TLS != TLSDefault && r.TLS != TLSImplicit:
		return r, fmt.Errorf("%w: ftps:// is implicit TLS; use ftp:// with tls=%v", errInvalidOption, r.TLS)
	case r.implicit:
		r.TLS = TLSImplicit
	case r.TLS == TLSImplicit:
		return r, fmt.Errorf("%w: implicit TLS needs an ftps:// URL", errInvalidOption)
	case r.TLS == TLSDefault:
		r.TLS = TLSPrefer
	case r.TLS < 0 || r.TLS > TLSImplicit:
		return r, fmt.Errorf("%w: unknown TLS mode %d", errInvalidOption, int(r.TLS))
	}
	if r.TLSMaxVersion != 0 && r.TLSMaxVersion < tls.VersionTLS12 {
		return r, fmt.Errorf("%w: TLSMaxVersion below TLS 1.2", errInvalidOption)
	}
	if r.PassiveAddress != PassiveControl && r.PassiveAddress != PassiveServer {
		return r, fmt.Errorf("%w: unknown PassiveAddress %d", errInvalidOption, int(r.PassiveAddress))
	}
	if r.AnonymousPassword == "" {
		r.AnonymousPassword = DefaultAnonymousPassword
	}
	for _, d := range []struct {
		name string
		v    *time.Duration
		def  time.Duration
	}{
		{"DialTimeout", &r.DialTimeout, DefaultDialTimeout},
		{"CallTimeout", &r.CallTimeout, DefaultCallTimeout},
		{"DataTimeout", &r.DataTimeout, DefaultDataTimeout},
		{"ListTimeout", &r.ListTimeout, DefaultListTimeout},
		{"MaxIdle", &r.MaxIdle, DefaultMaxIdle},
		{"StreamIdle", &r.StreamIdle, DefaultStreamIdle},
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
		{"MaxConns", &r.MaxConns, DefaultMaxConns, maxMaxConns},
		{"MaxOpenFiles", &r.MaxOpenFiles, DefaultMaxOpenFiles, maxMaxOpenFiles},
		{"MaxDirEntries", &r.MaxDirEntries, DefaultMaxDirEntries, 1 << 24},
		{"MaxReplyLines", &r.MaxReplyLines, DefaultMaxReplyLines, maxMaxReplyLines},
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
	for _, n := range []struct {
		name string
		v    *int64
		def  int64
	}{
		{"MaxListBytes", &r.MaxListBytes, DefaultMaxListBytes},
		{"SkipThreshold", &r.SkipThreshold, DefaultSkipThreshold},
		{"MaxReadFile", &r.MaxReadFile, DefaultMaxReadFile},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, n.name)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
	}
	switch {
	case r.SmallFile == 0:
		r.SmallFile = DefaultSmallFile
	case r.SmallFile < 0:
		r.SmallFile = 0
	case r.SmallFile > maxSmallFile:
		return r, fmt.Errorf("%w: SmallFile %d exceeds %d", errInvalidOption, r.SmallFile, maxSmallFile)
	}
	for _, p := range r.Ports {
		if p.Start == 0 || p.End < p.Start {
			return r, fmt.Errorf("%w: port range %v", errInvalidOption, p)
		}
	}
	if r.ActiveAddress != "" {
		a, err := netip.ParseAddr(r.ActiveAddress)
		if err != nil {
			return r, fmt.Errorf("%w: ActiveAddress %q is not an IP address", errInvalidOption, r.ActiveAddress)
		}
		r.activeAddr = a
	}
	return r, nil
}

var errNoHost = errors.New("ftp: URL has no host")
