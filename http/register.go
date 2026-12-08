package http

import (
	"context"
	"fmt"
	"net/url"

	pfs "personal/fs"
	"personal/fs/internal/urlopt"
)

func init() {
	pfs.Register("http", openURL)
	pfs.Register("https", openURL)
}

// openURL is the registry opener. The query parameters become Options, and
// the rest of the URL is the directory to serve.
func openURL(ctx context.Context, u *url.URL, cfg *pfs.OpenConfig) (pfs.FS, error) {
	var o Options
	if err := urlopt.Decode(&o, u.Query()); err != nil {
		return nil, fmt.Errorf("http: URL %q: %w", u.Redacted(), err)
	}
	o.Credentials = cfg.Credentials
	o.Logger = cfg.Logger
	// Precedence: defaults, URL query (above), then With* options in order.
	for _, v := range cfg.ProtocolOptions(u.Scheme) {
		if opt, ok := v.(Option); ok {
			opt(&o)
		}
	}
	base := *u
	base.RawQuery = ""
	f, err := Dial(ctx, base.String(), &o)
	if err != nil {
		return nil, err
	}
	return f, nil
}
