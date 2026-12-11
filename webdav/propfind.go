package webdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/webdav/internal/dav"
)

// The ownCloud and Nextcloud namespace, used by the "oc" extension.
const nsOC = "http://owncloud.org/ns"

var (
	propOCFileID = dav.PropName{Space: nsOC, Local: "fileid"}
	propOCSize   = dav.PropName{Space: nsOC, Local: "size"}
)

// extraProps returns the non-core properties to request.
func (c *core) extraProps() []dav.PropName {
	for _, e := range c.opts.Extensions {
		if e == "oc" {
			return []dav.PropName{propOCFileID, propOCSize}
		}
	}
	return nil
}

func (c *core) decoderConfig() dav.Config {
	return dav.Config{
		MaxBytes:     c.opts.MaxResponseBytes,
		MaxResponses: c.opts.MaxEntries,
		MaxDepth:     c.opts.MaxXMLDepth,
		Extra:        c.extraProps(),
	}
}

// propfind sends a PROPFIND for u and returns the 207 reply and the base
// that validates its hrefs. The caller closes the body. The base follows
// redirects: a collection requested without its trailing slash is answered
// from the URL with the slash.
func (c *core) propfind(ctx context.Context, u *url.URL, depth string) (*http.Response, *dav.Base, error) {
	body, err := dav.PropfindBody(c.extraProps()...)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.do(ctx, "PROPFIND", u, http.Header{
		"Depth":        {depth},
		"Content-Type": {"application/xml; charset=utf-8"},
		"Prefer":       {"return=minimal"},
	}, string(body))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusMultiStatus {
		err := c.davStatusError(resp)
		_ = resp.Body.Close()
		return nil, nil, err
	}
	final := u
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL
	}
	base, err := dav.NewBase(final)
	if err != nil {
		_ = resp.Body.Close()
		return nil, nil, err
	}
	return resp, base, nil
}

// davStatusError describes a non-207 PROPFIND reply, including the DAV error
// condition from the body when there is one.
func (c *core) davStatusError(resp *http.Response) error {
	e := &Error{Op: "PROPFIND", Status: resp.StatusCode}
	if resp.Request != nil {
		e.Op = resp.Request.Method
		if resp.Request.URL != nil {
			e.Path = resp.Request.URL.EscapedPath()
		}
	}
	if strings.Contains(resp.Header.Get("Content-Type"), "xml") {
		cfg := c.decoderConfig()
		cfg.MaxBytes = 64 << 10
		if conds, err := dav.ReadError(resp.Body, cfg); err == nil && len(conds) > 0 {
			e.Precondition = conds[0].Local
		}
	}
	return e
}

// stat returns the properties of name with a PROPFIND of Depth 0.
func (f *FS) stat(ctx context.Context, name string) (*fileInfo, error) {
	u := f.urlFor(name, false)
	resp, base, err := f.c.propfind(ctx, u, "0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	dec := dav.NewDecoder(resp.Body, f.c.decoderConfig())
	for {
		r, err := dec.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("webdav: PROPFIND reply has no entry for the requested resource")
		}
		if err != nil {
			return nil, err
		}
		ref, err := base.Resolve(r.Href)
		if err != nil || ref.Name != "." {
			continue // a Depth 0 reply holds only the resource itself; ignore anything else
		}
		if r.Status == http.StatusNotFound {
			return nil, &Error{Op: "PROPFIND", Path: u.EscapedPath(), Status: http.StatusNotFound}
		}
		props, perr := r.Props()
		if perr != nil {
			return nil, perr
		}
		return f.c.infoFor(path.Base(name), props, ref.Dir), nil
	}
}

// list reads the members of the collection name with a PROPFIND of Depth 1.
// Entries are sorted by name. An entry with an invalid property value is
// kept and reports the problem through DirEntry.Info.
func (f *FS) list(ctx context.Context, name string) ([]dirEntry, error) {
	resp, base, err := f.c.propfind(ctx, f.urlFor(name, true), "1")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	// MaxEntries counts members. The reply also holds the collection's own
	// response, so allow one more element and count the members below.
	limit := f.c.opts.MaxEntries
	cfg := f.c.decoderConfig()
	if limit < math.MaxInt {
		cfg.MaxResponses = limit + 1
	}
	dec := dav.NewDecoder(resp.Body, cfg)
	var out []dirEntry
	seen := map[string]struct{}{}
	for {
		r, err := dec.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		ref, err := base.Resolve(r.Href)
		if err != nil {
			if f.c.log.Enabled(ctx, slog.LevelDebug) {
				f.c.log.Debug(ctx, "webdav: ignoring href", slog.String("href", clipHref(r.Href)), slog.Any(logx.KeyErr, err))
			}
			continue
		}
		if ref.Name == "." || strings.Contains(ref.Name, "/") || r.Status == http.StatusNotFound {
			continue // the collection itself, deeper entries, removed entries
		}
		if _, dup := seen[ref.Name]; dup {
			if f.c.log.Enabled(ctx, slog.LevelDebug) {
				f.c.log.Debug(ctx, "webdav: duplicate entry", slog.String("name", ref.Name))
			}
			continue
		}
		if len(out) == limit {
			return nil, fmt.Errorf("%w (limit %d)", dav.ErrTooManyResponses, limit)
		}
		seen[ref.Name] = struct{}{}
		props, perr := r.Props()
		e := dirEntry{info: f.c.infoFor(ref.Name, props, ref.Dir), err: perr}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b dirEntry) int { return strings.Compare(a.info.name, b.info.name) })
	return out, nil
}

// infoFor builds the file info for a name and its properties. dirHint is
// whether the href ended in a slash; it decides only when the server sent no
// resourcetype.
func (c *core) infoFor(name string, p dav.Props, dirHint bool) *fileInfo {
	fi := &fileInfo{name: name, size: -1, mod: p.ModTime}
	fi.dir = dirHint
	if p.HasResourceType {
		fi.dir = p.IsCollection
	}
	if fi.dir {
		fi.size = 0
	} else if p.HasSize {
		fi.size = p.Size
	}
	fi.attr = Attr{
		ETag:        p.ETag,
		ContentType: p.ContentType,
		DisplayName: p.DisplayName,
		Created:     p.Created,
		FileID:      p.Extra[propOCFileID],
	}
	// Skip the parse when the property is absent: ParseInt("") allocates a
	// NumError for every entry of a listing from a server without oc:size.
	if sz := p.Extra[propOCSize]; sz != "" {
		if n, err := strconv.ParseInt(sz, 10, 64); err == nil && n >= 0 {
			fi.attr.Size = n
		}
	}
	return fi
}

// clipHref shortens a server-supplied string for logging.
func clipHref(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
