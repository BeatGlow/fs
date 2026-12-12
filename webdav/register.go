package webdav

import (
	"context"
	"fmt"
	"net/url"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func init() {
	fs.Register("webdav", open)
	fs.Register("webdavs", open)
}

// open implements the registry opener. The scheme webdav maps to http and
// webdavs to https.
func open(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (fs.FS, error) {
	f, err := openKind(ctx, u, cfg, u.Scheme)
	if err != nil {
		return nil, err // not f: a nil *FS in an interface is not nil
	}
	return f, nil
}

// openKind is the code path of the registry opener and of [Dial]. kind selects
// the protocol options in cfg.
func openKind(ctx context.Context, u *url.URL, cfg *fs.OpenConfig, kind string) (*FS, error) {
	var o Options
	if err := urlopt.Decode(&o, u.Query()); err != nil {
		return nil, fmt.Errorf("webdav: URL %q: %w", u.Redacted(), err)
	}
	for _, v := range cfg.ProtocolOptions(kind) {
		opt, ok := v.(Option)
		if !ok {
			return nil, fmt.Errorf("webdav: unexpected option type %T", v)
		}
		opt(&o)
	}
	// Credentials and the logger come from the fs options, after the Option
	// values, which cannot touch them.
	o.creds = cfg.Credentials
	o.reqURL = fs.RequestURL(u)
	o.reqURL.RawQuery = ""
	o.trust, o.roots = httpx.NewTrust(cfg, o.reqURL, "")
	o.addr = cfg.Address()
	o.state = statex.FromConfig(cfg)
	o.log = logx.New(cfg.Logger).With(logx.KeyKind, "webdav", logx.KeyHost, u.Host)
	return dialOptions(ctx, u.String(), o)
}
