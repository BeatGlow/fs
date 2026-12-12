package smb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/internal/urlopt"
)

// kind is the URL scheme this package registers, the kind its options
// apply to, and the file system type it reports.
const kind = "smb"

func init() {
	fs.Register(kind, open)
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
		o.Domain, o.User = splitUser(u.User.Username())
		o.password, o.hasPassword = u.User.Password()
	}
	if err := urlopt.Decode(&o, u.Query()); err != nil {
		return nil, fmt.Errorf("smb: URL %q: %w", u.Redacted(), err)
	}
	for _, v := range cfg.ProtocolOptions(kind) {
		opt, ok := v.(Option)
		if !ok {
			return nil, fmt.Errorf("smb: unexpected option type %T", v)
		}
		opt(&o)
	}
	// Credentials and the logger come from the fs options, after the Option
	// values, which cannot touch them.
	o.creds = cfg.Credentials
	o.state = statex.FromConfig(cfg)
	addr := net.JoinHostPort(host, port)
	o.log = logx.New(cfg.Logger).With(logx.KeyKind, kind, logx.KeyHost, addr)
	if o.hasPassword && o.creds == nil {
		o.log.Warn(ctx, "smb password taken from the URL; prefer fs.WithCredentials")
	}
	r, err := o.resolved()
	if err != nil {
		return nil, err
	}
	share, root, err := splitPath(u.Path)
	if err != nil {
		return nil, err
	}
	l := &login{o: &r, u: u, host: host, log: r.log}
	// The URL host stays the identity (l.host); only the dialed address
	// changes, and the reconnect pin follows it.
	dialAddr := addr
	if a := cfg.Address(); a.IsValid() {
		dialAddr = net.JoinHostPort(a.String(), port)
	}
	return dial(ctx, &r, l, dialAddr, share, root)
}

// splitUser splits the URL user DOMAIN;user (or the escaped form
// DOMAIN%3Buser) into its parts.
func splitUser(s string) (domain, user string) {
	if d, u, ok := strings.Cut(s, ";"); ok {
		return d, u
	}
	return "", s
}

// splitPath splits the URL path /share/dir/... into the share name and a
// slash-separated path inside it ("." for the share root). An empty path
// gives an empty share: the server's share list.
func splitPath(p string) (share, root string, err error) {
	p = strings.Trim(p, "/")
	if p == "" {
		return "", ".", nil
	}
	share, rest, _ := strings.Cut(p, "/")
	if strings.ContainsAny(share, `\:*?"<>|`+"\x00") {
		return "", "", fmt.Errorf("smb: invalid share name %q", share)
	}
	if rest == "" {
		return share, ".", nil
	}
	if err := check("open", rest); err != nil {
		return "", "", fmt.Errorf("smb: URL path: %w", err)
	}
	return share, rest, nil
}

// Dial connects to the server named by rawURL, logs in and returns a file
// system rooted at the URL's path. The URL form is
//
//	smb://[[DOMAIN;]user[:password]@]host[:port]/share[/path][?param=value...]
//
// The path must name a directory. A URL without a share opens the whole
// server: the root lists its disk shares (see [Share] and
// Options.HiddenShares), and each share is a directory below it,
// connected on first use. Listing the root needs the server's share list
// (MS-SRVS NetrShareEnum over the srvsvc pipe of IPC$); a server without
// one gives an error that matches [errors.ErrUnsupported] there, while
// paths below a share still work. With a share in the URL, IPC$ is never
// used.
//
// Without a user name the client tries an anonymous login first. An anonymous
// or guest session is unsigned, so the client does not keep one unless
// [Options].AllowUnsigned is set (?unsigned=true). Whenever the server refuses
// the anonymous login, or the session is unsigned and not allowed, the client
// asks the credentials provider from [github.com/BeatGlow/fs.WithCredentials],
// up to three times, and without a provider fails (with [ErrUnsigned] for an
// unsigned session). With AllowUnsigned, the provider is also asked when the
// share does not exist for the anonymous session (which some NAS servers answer
// for users who may not enter it). A password in the URL is a static fallback
// for when no provider is given; avoid it. The user "guest" with an empty
// password asks for the guest account and needs AllowUnsigned, as does any
// login with an empty password. Logins that fail for good give an error that
// matches [ErrAuth]. User sessions with a password are always signed. The saved
// credentials are sent again only a few times per ten minutes (see
// [ErrReloginLimit]).
//
// With [github.com/BeatGlow/fs.WithAddress] Dial connects to that address (on
// the URL's port) instead of resolving the URL's host, also for reconnects and
// through a custom Dialer; the URL's host stays the server's name for the NTLM
// target name, the negotiate server name and the tree connect paths.
//
// Dial uses the query parameters and options as [github.com/BeatGlow/fs.Open]
// does: the url tags of [Options] first, then opts in the order given. opts mix
// this package's [Option] values with [github.com/BeatGlow/fs.WithCredentials]
// and [github.com/BeatGlow/fs.WithLogger]; an option for another kind of file
// system fails with [github.com/BeatGlow/fs.ErrOptionKind].
//
// ctx bounds connecting and logging in only. Call [FS.Close] to release
// the connection.
func Dial(ctx context.Context, rawURL string, opts ...fs.OpenOption) (*FS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never echo the URL
		}
		return nil, fmt.Errorf("smb: parse URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, kind) {
		return nil, fmt.Errorf("smb: URL scheme %q, want smb", u.Scheme)
	}
	cfg, err := fs.NewOpenConfig(kind, opts...)
	if err != nil {
		return nil, err
	}
	return openConfig(ctx, u, cfg)
}
