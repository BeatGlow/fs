package index

import (
	"net/url"
	"strings"
)

// skipSchemes are URL schemes that never name a child of the directory. A
// colon before the first slash with any other prefix ("a:b") is taken as a
// file name that the server did not escape.
var skipSchemes = map[string]bool{
	"http": true, "https": true, "ftp": true, "mailto": true, "javascript": true,
	"data": true, "tel": true, "file": true, "ws": true, "wss": true, "about": true,
}

// CleanHref turns the href of a listing link into the name of a direct
// child of the directory dirPath (decoded, with a trailing slash, for
// example "/a b/"). It reports ok=false for parent and self links, absolute
// and cross-host URLs, links with a query or fragment (Apache sort links),
// links outside the directory, nested paths, and unusable names. dir is true
// when the href ends in a slash.
func CleanHref(href, dirPath string) (name string, dir, ok bool) {
	return cleanHref(href, dirPath, "")
}

// Origin returns the origin of u as cleanHref compares it: the scheme and
// host in lower case and the port unless it is the scheme's default, as in
// "http://example.com:8080". It is empty unless u is an http or https URL with
// a host.
func Origin(u *url.URL) string {
	if u == nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	switch port := u.Port(); {
	case port == "", scheme == "http" && port == "80", scheme == "https" && port == "443":
		return scheme + "://" + host
	default:
		return scheme + "://" + host + ":" + port
	}
}

// cleanHref is CleanHref for a listing served from origin (see [Origin]). An
// absolute http(s) or scheme-relative href is taken by its path when its
// origin is origin, and refused otherwise or when origin is empty.
func cleanHref(href, dirPath, origin string) (name string, dir, ok bool) {
	href = strings.TrimSpace(href)
	if href == "" || strings.ContainsAny(href, "?#") {
		return "", false, false
	}
	if strings.HasPrefix(href, "//") || hasHTTPScheme(href) {
		p, good := sameOriginPath(href, origin)
		if !good {
			return "", false, false
		}
		href = p
	}
	if i := strings.IndexByte(href, ':'); i > 0 && !strings.ContainsAny(href[:i], "/") {
		if skipSchemes[strings.ToLower(href[:i])] {
			return "", false, false
		}
	}
	if name, dir, ok, handled := cleanSimpleHref(href); handled {
		return name, dir, ok
	}
	segs := strings.Split(href, "/")
	for i, s := range segs {
		d, err := url.PathUnescape(s)
		if err != nil {
			return "", false, false
		}
		segs[i] = d
	}
	if segs[0] == "" && len(segs) > 1 { // path-absolute: must sit under dirPath
		want := strings.Split(strings.Trim(dirPath, "/"), "/")
		if strings.Trim(dirPath, "/") == "" {
			want = nil
		}
		rest := segs[1:]
		if len(rest) < len(want) {
			return "", false, false
		}
		for i, w := range want {
			if rest[i] != w {
				return "", false, false
			}
		}
		segs = rest[len(want):]
	} else {
		for len(segs) > 1 && segs[0] == "." {
			segs = segs[1:]
		}
	}
	switch len(segs) {
	case 1:
		name = segs[0]
	case 2:
		if segs[1] != "" {
			return "", false, false
		}
		name, dir = segs[0], true
	default:
		return "", false, false
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", false, false
	}
	return name, dir, true
}

// hasHTTPScheme reports whether href starts with "http:" or "https:" in any
// case.
func hasHTTPScheme(href string) bool {
	i := strings.IndexByte(href, ':')
	if i < 0 {
		return false
	}
	scheme := strings.ToLower(href[:i])
	return scheme == "http" || scheme == "https"
}

// sameOriginPath returns the escaped path of the absolute or scheme-relative
// href when its origin is origin. A scheme-relative href takes the scheme of
// origin. URLs with userinfo are refused.
func sameOriginPath(href, origin string) (string, bool) {
	if origin == "" {
		return "", false
	}
	u, err := url.Parse(href)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" {
		return "", false
	}
	if u.Scheme == "" {
		u.Scheme, _, _ = strings.Cut(origin, "://")
	}
	if Origin(u) != origin {
		return "", false
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return p, true
}

// cleanSimpleHref handles the common href "name" or "name/": a single path
// segment, no colon. It gives the same answer as the general path in
// CleanHref and allocates only when the name has escapes. handled is false
// for any other form.
func cleanSimpleHref(href string) (name string, dir, ok, handled bool) {
	seg := href
	for i := 0; i < len(href); i++ {
		switch href[i] {
		case ':':
			return "", false, false, false
		case '/':
			if i != len(href)-1 || i == 0 {
				return "", false, false, false
			}
			seg, dir = href[:i], true
		}
	}
	name, err := url.PathUnescape(seg)
	if err != nil || name == "" || name == "." || name == ".." || strings.IndexByte(name, 0) >= 0 || strings.IndexByte(name, '/') >= 0 {
		return "", false, false, true
	}
	return name, dir, true, true
}
