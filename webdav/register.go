package webdav

import (
	"context"
	"fmt"
	"net/url"

	pfs "personal/fs"
	"personal/fs/internal/urlopt"
)

func init() {
	pfs.Register("webdav", open)
	pfs.Register("webdavs", open)
}

// open implements the registry opener. The scheme webdav maps to http and
// webdavs to https.
func open(ctx context.Context, u *url.URL, cfg *pfs.OpenConfig) (pfs.FS, error) {
	var o Options
	if err := urlopt.Decode(&o, u.Query()); err != nil {
		return nil, fmt.Errorf("webdav: URL %q: %w", u.Redacted(), err)
	}
	o.Credentials = cfg.Credentials
	o.Logger = cfg.Logger
	for _, v := range cfg.ProtocolOptions(u.Scheme) {
		opt, ok := v.(Option)
		if !ok {
			return nil, fmt.Errorf("webdav: unexpected option type %T", v)
		}
		opt(&o)
	}
	f, err := dialOptions(ctx, u.String(), o)
	if err != nil {
		return nil, err
	}
	return f, nil
}
