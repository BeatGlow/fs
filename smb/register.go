package smb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
)

// closeTimeout bounds a CLOSE sent when a File is closed.
const closeTimeout = 5 * time.Second

func init() {
	pfs.Register("smb", open)
}

// open implements the registry opener.
func open(ctx context.Context, u *url.URL, cfg *pfs.OpenConfig) (pfs.FS, error) {
	f, err := openConfig(ctx, u, cfg)
	if err != nil {
		return nil, err // not f: a nil *FS in an interface is not nil
	}
	return f, nil
}

// openConfig is the code path of the registry opener and of Dial.
func openConfig(ctx context.Context, u *url.URL, cfg *pfs.OpenConfig) (*FS, error) {
	host := u.Hostname()
	if host == "" {
		return nil, errNoHost
	}
	port := u.Port()
	if port == "" {
		port = DefaultPort
	}
	if u.User != nil {
		return nil, fmt.Errorf("smb: user names and passwords in the URL are not supported yet: %w", errors.ErrUnsupported)
	}
	if len(u.Query()) > 0 {
		return nil, fmt.Errorf("smb: URL parameters are not supported yet: %w", errors.ErrUnsupported)
	}
	if len(cfg.ProtocolOptions("smb")) > 0 {
		return nil, fmt.Errorf("smb: options are not supported yet: %w", errors.ErrUnsupported)
	}
	share, root, err := splitPath(u.Path)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(host, port)
	log := logx.New(cfg.Logger).With(logx.KeyKind, "smb", logx.KeyHost, addr)
	return dial(ctx, log, addr, host, share, root)
}

// splitPath splits the URL path /share/dir/... into the share name and a
// slash-separated path inside it ("." for the share root).
func splitPath(p string) (share, root string, err error) {
	p = strings.Trim(p, "/")
	if p == "" {
		return "", "", errNoShare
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

// Dial connects to the server named by rawURL, logs in anonymously and
// returns a file system rooted at the URL's path. The URL form is
//
//	smb://host[:port]/share[/path]
//
// The path must name a directory. This version supports anonymous access
// only: a URL with a user name or query parameters fails with an error
// that matches [errors.ErrUnsupported], and so does a URL without a share.
// A server or share that refuses anonymous access gives an error that
// matches [ErrAuth].
//
// ctx bounds connecting and logging in only. Call [FS.Close] to release
// the connection.
func Dial(ctx context.Context, rawURL string, opts ...pfs.OpenOption) (*FS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never echo the URL
		}
		return nil, fmt.Errorf("smb: parse URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "smb") {
		return nil, fmt.Errorf("smb: URL scheme %q, want smb", u.Scheme)
	}
	cfg, err := pfs.NewOpenConfig("smb", opts...)
	if err != nil {
		return nil, err
	}
	return openConfig(ctx, u, cfg)
}
