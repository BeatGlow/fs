package nfs

import (
	"context"
	"fmt"
	gofs "io/fs"
	"net"
	"net/url"
	"strings"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func init() {
	fs.Register("nfs", open)
}

// open implements the registry opener; see the package documentation for
// the URL form.
func open(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (fs.FS, error) {
	f, err := openConfig(ctx, u, cfg, nil)
	if err != nil {
		return nil, err // not f: a nil *FS in an interface is not nil
	}
	return f, nil
}

// openURL is open with an optional backend dialer that tests inject.
func openURL(ctx context.Context, u *url.URL, dial backendDialer) (*FS, error) {
	return openConfig(ctx, u, nil, dial)
}

func openConfig(ctx context.Context, u *url.URL, cfg *fs.OpenConfig, dial backendDialer) (*FS, error) {
	host, port := u.Hostname(), u.Port()
	if host == "" {
		return nil, fmt.Errorf("nfs: URL %q has no host", u.Redacted())
	}
	if port == "" {
		port = DefaultPort
	}
	o := Options{dialBackend: dial}
	addr := net.JoinHostPort(host, port)
	if cfg != nil {
		o.state = statex.FromConfig(cfg)
		o.log = logx.New(cfg.Logger).With(logx.KeyKind, "nfs", logx.KeyHost, addr)
		// fs.WithAddress changes only where to connect; the URL host stays
		// the name in logs.
		if a := cfg.Address(); a.IsValid() {
			addr = net.JoinHostPort(a.String(), port)
		}
	}
	q := u.Query()
	if len(q["export"]) > 1 {
		return nil, fmt.Errorf("nfs: URL parameter %q: %w", "export", urlopt.ErrRepeated)
	}
	explicit := q.Get("export")
	q.Del("export")
	if err := urlopt.Decode(&o, q); err != nil {
		return nil, fmt.Errorf("nfs: URL %q: %w", u.Redacted(), err)
	}
	// Options given to Open come after the URL, in the order given.
	if cfg != nil {
		for _, v := range cfg.ProtocolOptions("nfs") {
			opt, ok := v.(Option)
			if !ok {
				return nil, fmt.Errorf("nfs: unexpected option of type %T", v)
			}
			opt(&o)
		}
	}
	if explicit == "" {
		return dialOptions(ctx, addr, u.Path, &o)
	}
	f, err := dialOptions(ctx, addr, explicit, &o)
	if err != nil {
		return nil, err
	}
	dir := strings.Trim(u.Path, "/")
	if dir == "" {
		return f, nil
	}
	if !gofs.ValidPath(dir) {
		_ = f.Close()
		return nil, fmt.Errorf("nfs: URL path %q is not a valid sub-directory: %w", u.Path, gofs.ErrInvalid)
	}
	v, err := f.subFS(dir)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	// The view owns the connection: closing it closes the mount.
	v.sub = false
	return v, nil
}
