package sftp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func init() {
	fs.Register("sftp", open)
}

// open implements the registry opener.
func open(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (fs.FS, error) {
	f, err := openConfig(ctx, u, cfg)
	if err != nil {
		return nil, err // not f: a nil *FS in an interface is not nil
	}
	return f, nil
}

// openConfig is the code path of the registry opener and of [Dial].
func openConfig(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (*FS, error) {
	host := u.Hostname()
	if host == "" {
		return nil, errNoHost
	}
	port := u.Port()
	if port == "" {
		port = DefaultPort
	}
	var o Options
	if u.User != nil {
		o.User = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			o.password = pw
		}
	}
	if err := urlopt.Decode(&o, u.Query()); err != nil {
		return nil, fmt.Errorf("sftp: URL %q: %w", u.Redacted(), err)
	}
	if o.HostKeyPolicy == HostKeyAcceptNew {
		// Only Go code may record unknown keys without asking the
		// application; the session's text decoder accepts the word.
		return nil, fmt.Errorf("%w: URL %q: host key policy \"accept-new\" cannot be set from the URL; use WithHostKeyPolicy", errInvalidOption, u.Redacted())
	}
	for _, v := range cfg.ProtocolOptions("sftp") {
		opt, ok := v.(Option)
		if !ok {
			return nil, fmt.Errorf("sftp: unexpected option type %T", v)
		}
		opt(&o)
	}
	// Credentials and the logger come from the fs options, after the Option
	// values, which cannot touch them.
	o.creds = cfg.Credentials
	o.pins = cfg.TrustedFingerprints()
	o.state = statex.FromConfig(cfg)
	addr := net.JoinHostPort(host, port)
	o.log = logx.New(cfg.Logger).With(logx.KeyKind, "sftp", logx.KeyHost, addr)
	if o.Agent {
		o.agentSock = o.AgentSocket
		if o.agentSock == "" {
			o.agentSock = os.Getenv("SSH_AUTH_SOCK")
		}
	}
	o.appKnownHosts = appKnownHosts(cfg.ConfigDir())
	var dialAddr string
	if a := cfg.Address(); a.IsValid() {
		dialAddr = net.JoinHostPort(a.String(), port)
	}
	return dialOptions(ctx, o, addr, dialAddr, rootArg(u.Path))
}

// rootArg turns the URL path into the argument of REALPATH. An empty path
// and "/~" name the login directory, "/~/x" is x inside it, anything else is
// absolute.
func rootArg(p string) string {
	switch {
	case p == "":
		return "."
	case p == "/~":
		return "."
	case strings.HasPrefix(p, "/~/"):
		return "." + p[2:]
	}
	return p
}

// Dial connects to the server named by rawURL, logs in and returns a file
// system rooted at the URL's path. The URL form is
//
//	sftp://[user[:password]@]host[:port]/path[?param=value...]
//
// The path is resolved on the server with REALPATH and must be a directory.
// It is absolute, except that a first component "~" stands for the login
// directory: sftp://host/~/music is the "music" directory inside it, and an
// empty path or sftp://host/~ is the login directory itself. A password in
// the URL is a static fallback for when no credentials provider is given;
// avoid it, and pass [github.com/BeatGlow/fs.WithCredentials] instead.
//
// Dial uses the query parameters and options as [github.com/BeatGlow/fs.Open]
// does: the url tags of [Options] first, then opts in the order given. opts mix
// this package's [Option] values with [github.com/BeatGlow/fs.WithCredentials]
// and [github.com/BeatGlow/fs.WithLogger]; an option for another kind of file
// system fails with [github.com/BeatGlow/fs.ErrOptionKind].
//
// With [github.com/BeatGlow/fs.WithAddress] Dial connects to that address
// instead of resolving the URL's host, on the URL's port; the host key check,
// known_hosts and trust requests still use the URL's host. A custom Dialer gets
// the address.
//
// ctx bounds connecting only. Call [FS.Close] to release the connection.
func Dial(ctx context.Context, rawURL string, opts ...fs.OpenOption) (*FS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never echo the URL
		}
		return nil, fmt.Errorf("sftp: parse URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "sftp") {
		return nil, fmt.Errorf("sftp: URL scheme %q, want sftp", u.Scheme)
	}
	cfg, err := fs.NewOpenConfig("sftp", opts...)
	if err != nil {
		return nil, err
	}
	return openConfig(ctx, u, cfg)
}
