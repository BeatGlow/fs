package smb

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Defaults and limits of [Options].
const (
	DefaultDialTimeout = 15 * time.Second
	DefaultCallTimeout = 30 * time.Second
	DefaultDirBuffer   = 64 << 10
	DefaultMaxReadFile = 256 << 20

	minDirBuffer = 4 << 10
	maxDirBuffer = 1 << 20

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
// query string of an smb:// URL passed to fs.Open; the others only from Go
// code.
//
// Secrets never appear here. Passwords come from fs.WithCredentials, or
// from the userinfo of the URL as a static fallback.
type Options struct {
	// User is the login name. The user part of the URL is the starting
	// value (smb://DOMAIN;user@host/share), so a query parameter or
	// [WithUser] replaces it. When it is empty the client logs in
	// anonymously first and asks the credentials provider only if the
	// server refuses. The name "guest" with an empty password asks for the
	// server's guest account. Query parameter: user.
	User string `url:"user"`

	// Domain is the account domain or workgroup. The DOMAIN; prefix of the
	// URL's user is the starting value; a Domain from the credentials
	// provider wins over both. Default: empty, which most servers accept
	// for local accounts. Query parameter: domain.
	Domain string `url:"domain"`

	// Dialects lists the dialects to offer: any of 2.0.2, 2.1, 3.0, 3.0.2
	// and 3.1.1. Default: all five. Query parameter: vers (comma-separated
	// or repeated).
	Dialects []string `url:"vers"`

	// RequireSigning fails the dial unless the session is signed, which
	// rules out guest and anonymous access. User logins are always signed;
	// this also makes the client announce that it requires signing.
	// Default false. Query parameter: sign.
	RequireSigning bool `url:"sign"`

	// Encryption says when requests are encrypted. The default,
	// [EncryptAuto], encrypts whenever the connection can. [EncryptOn]
	// fails the dial when it cannot: that needs SMB 3.0 or later, a cipher
	// both sides support, and a user login, since guest and anonymous
	// sessions have no key. [EncryptOff] encrypts only what the server
	// demands, per session or per share. Query parameter: encrypt (auto,
	// on or off).
	Encryption EncryptionMode `url:"encrypt"`

	// ClientName is the workstation name sent in the NTLM login, at most
	// 15 characters. Default: the host name up to its first dot, upper
	// case. Query parameter: client.
	ClientName string `url:"client"`

	// DialTimeout bounds TCP connect, negotiation and login. Default 15s.
	// Query parameter: dialtimeout.
	DialTimeout time.Duration `url:"dialtimeout"`

	// CallTimeout bounds each operation's requests to the server (one
	// stat, one listing, one read), whatever the caller's context says.
	// Default 30s. Query parameter: timeout.
	CallTimeout time.Duration `url:"timeout"`

	// DirBuffer is the output buffer size in bytes of one directory
	// query. The server's MaxTransactSize lowers it. Default 65536, from
	// 4096 to 1048576. Query parameter: dirbuf.
	DirBuffer int `url:"dirbuf"`

	// MaxReadFile caps the size in bytes that ReadFile returns. Default
	// 256 MiB. Query parameter: maxreadfile.
	MaxReadFile int64 `url:"maxreadfile"`

	// Dialer connects the TCP socket. Default: a net.Dialer. Go only.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

	// password is the static password from the URL userinfo, used when no
	// credentials provider is set.
	password    string
	hasPassword bool

	// creds comes from fs.WithCredentials.
	creds fs.CredentialsProvider

	// log is built from fs.WithLogger; the nil Logger logs nothing.
	log logx.Logger
}

// Option sets one or more fields of [Options]. Pass options to [Dial] or to
// fs.Open; as an fs.OpenOption an Option applies only to the kind "smb".
// Options apply in the order given, after the URL. Credentials and the
// logger are not options of this package: pass fs.WithCredentials and
// fs.WithLogger.
type Option func(*Options)

// ApplyOpen implements fs.OpenOption.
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

// WithDialects sets Options.Dialects (URL parameter vers).
func WithDialects(dialects ...string) Option {
	return func(o *Options) { o.Dialects = dialects }
}

// WithRequireSigning sets Options.RequireSigning (URL parameter sign).
func WithRequireSigning() Option {
	return func(o *Options) { o.RequireSigning = true }
}

// WithEncryption sets Options.Encryption (URL parameter encrypt).
func WithEncryption(m EncryptionMode) Option {
	return func(o *Options) { o.Encryption = m }
}

// WithClientName sets Options.ClientName (URL parameter client).
func WithClientName(name string) Option {
	return func(o *Options) { o.ClientName = name }
}

// WithTimeouts sets DialTimeout and CallTimeout (URL parameters dialtimeout
// and timeout). A zero argument leaves that field unchanged.
func WithTimeouts(dial, call time.Duration) Option {
	return func(o *Options) {
		if dial != 0 {
			o.DialTimeout = dial
		}
		if call != 0 {
			o.CallTimeout = call
		}
	}
}

// WithDirBuffer sets Options.DirBuffer (URL parameter dirbuf).
func WithDirBuffer(n int) Option {
	return func(o *Options) { o.DirBuffer = n }
}

// WithMaxReadFile sets Options.MaxReadFile (URL parameter maxreadfile).
func WithMaxReadFile(n int64) Option {
	return func(o *Options) { o.MaxReadFile = n }
}

// WithDialer sets Options.Dialer.
func WithDialer(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *Options) { o.Dialer = f }
}

// errInvalidOption wraps option errors so errors.Is(err, fs.ErrInvalid) holds.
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
	if r.DirBuffer == 0 {
		r.DirBuffer = DefaultDirBuffer
	}
	if r.DirBuffer < minDirBuffer || r.DirBuffer > maxDirBuffer {
		return r, fmt.Errorf("%w: DirBuffer %d is outside %d to %d", errInvalidOption, r.DirBuffer, minDirBuffer, maxDirBuffer)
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
	if strings.ContainsAny(r.User+r.Domain, "\x00") {
		return r, fmt.Errorf("%w: NUL in user or domain", errInvalidOption)
	}
	return r, nil
}

// dialects parses Options.Dialects.
func (o *Options) dialects() ([]wire.Dialect, error) {
	if len(o.Dialects) == 0 {
		return session.AllDialects, nil
	}
	var out []wire.Dialect
	for _, s := range o.Dialects {
		d, ok := parseDialect(s)
		if !ok {
			return nil, fmt.Errorf("%w: unknown dialect %q (want 2.0.2, 2.1, 3.0, 3.0.2 or 3.1.1)", errInvalidOption, s)
		}
		out = append(out, d)
	}
	return out, nil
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
