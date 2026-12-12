package http

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func init() {
	fs.Register("http", openURL)
	fs.Register("https", openURL)
}

// openURL is the registry opener.
func openURL(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (fs.FS, error) {
	f, err := open(ctx, u, cfg)
	if err != nil {
		return nil, err // not f: a nil *FS in an interface is not nil
	}
	return f, nil
}

// open is the code path of the registry opener and of [Dial]. The query
// parameters become [Options], and the rest of the URL is the directory to
// serve.
func open(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (*FS, error) {
	kind := strings.ToLower(u.Scheme)
	var o Options
	if err := urlopt.Decode(&o, u.Query()); err != nil {
		return nil, fmt.Errorf("http: URL %q: %w", u.Redacted(), err)
	}
	// Precedence: defaults, URL query (above), then With* options in order.
	for _, v := range cfg.ProtocolOptions(kind) {
		if opt, ok := v.(Option); ok {
			opt(&o)
		}
	}
	// Credentials and the logger come from the fs options, after the
	// Option values, which cannot touch them.
	o.creds = cfg.Credentials
	o.reqURL = fs.RequestURL(u)
	o.reqURL.RawQuery = ""
	o.trust, o.roots = httpx.NewTrust(cfg, o.reqURL, "")
	o.addr = cfg.Address()
	o.state = statex.FromConfig(cfg)
	o.log = logx.New(cfg.Logger).With(logx.KeyKind, "http", logx.KeyHost, u.Host)
	base := *u
	base.RawQuery = ""
	return dial(ctx, base.String(), o)
}
