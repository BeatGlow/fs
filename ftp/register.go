package ftp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func init() {
	fs.Register("ftp", open)
	fs.Register("ftps", open)
}

// open implements the registry opener.
func open(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (fs.FS, error) {
	f, err := openConfig(ctx, u, cfg)
	if err != nil {
		return nil, err // not f: a nil *FS in an interface is not nil
	}
	return f, nil
}

// tlsRoots is what the fs options say about verifying certificates.
type tlsRoots struct {
	roots *x509.CertPool
	trust *httpx.Trust
}

// config builds the base TLS configuration for resolved options o.
func (t tlsRoots) config(o Options, host string) *tls.Config {
	c := &tls.Config{} //nolint:gosec // MinVersion is set below
	if o.TLSConfig != nil {
		c = o.TLSConfig.Clone()
	}
	if c.RootCAs == nil {
		c.RootCAs = t.roots
	}
	// Install does nothing when the configuration skips verification or
	// brings its own VerifyConnection, so a caller's own policy stands.
	t.trust.Install(c)
	if c.MinVersion < tls.VersionTLS12 {
		c.MinVersion = tls.VersionTLS12 // RFC 8996
	}
	if o.TLSMaxVersion != 0 {
		c.MaxVersion = uint16(o.TLSMaxVersion)
	}
	if c.ServerName == "" {
		c.ServerName = host
	}
	return c
}

// openConfig is the code path of the registry opener and of [Dial].
func openConfig(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (*FS, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host := u.Hostname()
	if host == "" {
		return nil, errNoHost
	}
	var o Options
	o.implicit = strings.EqualFold(u.Scheme, "ftps")
	port := u.Port()
	if port == "" {
		port = DefaultPort
		if o.implicit {
			port = DefaultImplicitPort
		}
	}
	if u.User != nil {
		o.User = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			o.password = pw
		}
	}
	if err := urlopt.Decode(&o, u.Query()); err != nil {
		return nil, fmt.Errorf("ftp: URL %q: %w", u.Redacted(), err)
	}
	for _, v := range cfg.ProtocolOptions(strings.ToLower(u.Scheme)) {
		opt, ok := v.(Option)
		if !ok {
			return nil, fmt.Errorf("ftp: unexpected option type %T", v)
		}
		opt(&o)
	}
	o.creds = cfg.Credentials
	o.state = statex.FromConfig(cfg)
	addr := net.JoinHostPort(host, port)
	o.log = logx.New(cfg.Logger).With(logx.KeyKind, "ftp", logx.KeyHost, addr)
	dialAddr := addr
	if a := cfg.Address(); a.IsValid() {
		dialAddr = net.JoinHostPort(a.String(), port)
	}
	trust, roots := httpx.NewTrust(cfg, u, "")
	return dialOptions(ctx, o, addr, dialAddr, host, u.Path, tlsRoots{roots: roots, trust: trust})
}

// Dial connects to the server named by rawURL, logs in and returns a file
// system rooted at the URL's path. The URL forms are
//
//	ftp://[user[:password]@]host[:port]/path[?param=value...]
//	ftps://[user[:password]@]host[:port]/path[?param=value...]
//
// ftp:// is plain FTP that upgrades to TLS with AUTH TLS when the server
// offers it (see [TLSMode]); ftps:// is implicit TLS, port 990 by default.
// Without a user the login is anonymous. A password in the URL is a static
// fallback for when the credentials provider has none; avoid it and pass
// fs.WithCredentials instead.
//
// The path is absolute on the server, except that an empty path, "/~", and
// a first component "~" refer to the login directory: ftp://host/~/music
// is "music" inside it. The path must be a directory.
//
// Dial uses the query parameters and options as fs.Open does: the url tags
// of [Options] first, then opts in the order given. opts mix this package's
// [Option] values with fs.WithCredentials, fs.WithLogger, fs.WithRootCAs and
// fs.TrustFingerprints; an option for another kind fails with
// fs.ErrOptionKind.
//
// With fs.WithAddress Dial connects to that address instead of resolving
// the URL's host, on the URL's port; TLS verification, trust and credential
// requests still use the URL's host.
//
// ctx bounds connecting only. Call [FS.Close] to release the connections.
func Dial(ctx context.Context, rawURL string, opts ...fs.OpenOption) (*FS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never echo the URL
		}
		return nil, fmt.Errorf("ftp: parse URL: %w", err)
	}
	kind := strings.ToLower(u.Scheme)
	if kind != "ftp" && kind != "ftps" {
		return nil, fmt.Errorf("ftp: URL scheme %q, want ftp or ftps", u.Scheme)
	}
	cfg, err := fs.NewOpenConfig(kind, opts...)
	if err != nil {
		return nil, err
	}
	return openConfig(ctx, u, cfg)
}
