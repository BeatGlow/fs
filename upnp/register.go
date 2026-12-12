package upnp

import (
	"context"
	"fmt"
	"net/url"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func init() { fs.Register("upnp", openURL) }

// openURL is the registry opener.
func openURL(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (fs.FS, error) {
	f, err := open(ctx, u, cfg)
	if err != nil {
		return nil, err // not f: a nil *FS in an interface is not nil
	}
	return f, nil
}

// open is the code path of the registry opener and of [Dial].
func open(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (*FS, error) {
	var o Options
	if err := urlopt.Decode(&o, u.Query()); err != nil {
		return nil, fmt.Errorf("upnp: URL %q: %w", u.Redacted(), err)
	}
	// Precedence: defaults, URL query (above), then With* options in order.
	for _, v := range cfg.ProtocolOptions("upnp") {
		opt, ok := v.(Option)
		if !ok {
			return nil, fmt.Errorf("upnp: unexpected option type %T", v)
		}
		opt(&o)
	}
	o.state = statex.FromConfig(cfg)
	o.log = logx.New(cfg.Logger).With(logx.KeyKind, "upnp", logx.KeyHost, u.Host)
	return dial(ctx, u, o)
}
