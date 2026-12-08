package dav

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"strings"
)

// ErrBadHref means an href from the server was rejected. The wrapped message
// says why.
var ErrBadHref = errors.New("dav: invalid href")

// Base validates hrefs against the URL a request was sent to and maps them to
// names relative to that URL. Create it with [NewBase]. It is immutable
// after construction and safe for concurrent use.
type Base struct {
	ref  *url.URL
	path string // decoded, without trailing slash; "" for the root
}

// NewBase returns a Base for the request URL u, which must be an absolute
// http or https URL with a clean path.
func NewBase(u *url.URL) (*Base, error) {
	if err := checkOrigin(u); err != nil {
		return nil, fmt.Errorf("dav: base URL: %w", err)
	}
	if err := checkPath(u.Path, false); err != nil {
		return nil, fmt.Errorf("dav: base URL: %w", err)
	}
	ref := *u
	ref.User, ref.RawQuery, ref.Fragment, ref.ForceQuery = nil, "", "", false
	return &Base{
		ref:  &ref,
		path: strings.TrimSuffix(u.Path, "/"),
	}, nil
}

// Ref is a validated href.
type Ref struct {
	// Name is the slash-separated, unrooted path relative to the base,
	// valid for [fs.ValidPath]. It is "." for the base itself.
	Name string

	// Dir is true when the href ended in a slash. Servers mark collections
	// that way; compare it with the resource type.
	Dir bool
}

// Resolve resolves href against the request URL and validates it:
//   - it is a relative or absolute http(s) reference without userinfo, query
//     or fragment;
//   - its scheme and host are ignored, because reverse proxies report
//     internal names; hrefs are never fetched, so only the path counts;
//   - after one percent-decoding no segment is ".", ".." or empty, none
//     contains "/" (including %2F), NUL or another control character;
//   - the path equals the base path or lies below it.
//
// Violations wrap [ErrBadHref].
func (b *Base) Resolve(href string) (Ref, error) {
	bad := func(format string, args ...any) (Ref, error) {
		return Ref{}, fmt.Errorf("%w: %q: %s", ErrBadHref, clip(href), fmt.Sprintf(format, args...))
	}
	if href == "" {
		return bad("empty")
	}
	u, err := url.Parse(href)
	if err != nil {
		return bad("%v", err)
	}
	switch {
	case u.Opaque != "":
		return bad("opaque URL")
	case u.User != nil:
		return bad("userinfo")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return bad("query or fragment")
	}
	if strings.Contains(strings.ToUpper(u.EscapedPath()), "%2F") {
		return bad("encoded slash")
	}
	if err := checkPath(u.Path, true); err != nil {
		return bad("%v", err)
	}
	res := b.ref.ResolveReference(u)
	p := res.Path
	dir := strings.HasSuffix(p, "/")
	p = strings.TrimSuffix(p, "/")
	var name string
	switch {
	case p == b.path:
		name = "."
	case strings.HasPrefix(p, b.path+"/"):
		name = p[len(b.path)+1:]
	default:
		return bad("outside %q", b.path+"/")
	}
	if !fs.ValidPath(name) {
		return bad("not a valid file name")
	}
	return Ref{Name: name, Dir: dir}, nil
}

// checkPath validates a decoded URL path. Relative hrefs may start without a
// slash; the base path must start with one.
func checkPath(p string, relativeOK bool) error {
	if p == "" {
		return nil
	}
	if !relativeOK && !strings.HasPrefix(p, "/") {
		return errors.New("path is not absolute")
	}
	segs := strings.Split(strings.TrimPrefix(strings.TrimSuffix(p, "/"), "/"), "/")
	for _, s := range segs {
		switch s {
		case "":
			if p == "/" {
				continue
			}
			return errors.New("empty path segment")
		case ".", "..":
			return fmt.Errorf("path segment %q", s)
		}
		for i := range len(s) {
			if c := s[i]; c < 0x20 || c == 0x7f {
				return fmt.Errorf("control character %#02x in path", c)
			}
		}
	}
	return nil
}

// checkOrigin requires an http or https URL with a host.
func checkOrigin(u *url.URL) error {
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("missing host")
	}
	return nil
}
