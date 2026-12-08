// Package idxtest is a fake autoindex web server for tests. It serves an
// io/fs.FS the way nginx, Apache and lighttpd do: directories without a
// trailing slash redirect to one with it, a directory URL answers with a
// listing in the chosen flavor, and files come with ETag, Last-Modified and
// Range support. Fault injection hooks let tests break any of that.
package idxtest

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"html"
	"io"
	iofs "io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Flavor selects the listing format.
type Flavor int

// Listing formats.
const (
	NginxJSON Flavor = iota
	NginxXML
	NginxHTML
	NginxHTMLRounded // autoindex_exact_size off
	ApacheTable
	ApachePre
	Lighttpd
	Generic   // bare <ul> of links, like Python's http.server
	NoListing // directories answer 403, like autoindex off
)

// Options configure a Server. The zero value is nginx JSON with every
// header on.
type Options struct {
	// Flavor is the listing format. Default NginxJSON.
	Flavor Flavor

	// NoETag omits the ETag header on files.
	NoETag bool

	// NoLastModified omits the Last-Modified header on files.
	NoLastModified bool

	// IgnoreRange makes files answer 200 with the whole body to a Range
	// request, like a server without range support.
	IgnoreRange bool

	// ListingContentType overrides the listing Content-Type, for example
	// "text/plain" to exercise body sniffing. Empty uses the flavor's type.
	ListingContentType string

	// Digest, if set, makes every request require HTTP Digest authentication
	// (RFC 7616, MD5, qop=auth) with these credentials.
	Digest *Digest

	// Intercept runs before normal handling. If it returns true it has
	// written the response and the request is not served further.
	Intercept func(w http.ResponseWriter, r *http.Request) bool
}

// Server is a running fake autoindex server.
type Server struct {
	*httptest.Server

	fsys iofs.FS
	opts Options

	mu       sync.Mutex
	requests []string
}

// New starts a server for fsys. Close it with Close.
func New(fsys iofs.FS, opts Options) *Server {
	s := &Server{fsys: fsys, opts: opts}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// NewTLS is like New but serves https with a self-signed certificate. Pass
// TLSConfig to the client under test.
func NewTLS(fsys iofs.FS, opts Options) *Server {
	s := &Server{fsys: fsys, opts: opts}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	return s
}

// TLSConfig returns a client configuration that trusts the server's
// certificate. It is only meaningful for servers made with NewTLS.
func (s *Server) TLSConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

// Requests returns the "METHOD path" lines of the requests so far.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// Count returns how many requests so far start with prefix.
func (s *Server) Count(prefix string) int {
	n := 0
	for _, r := range s.Requests() {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI())
	s.mu.Unlock()
	if s.opts.Digest != nil && !s.opts.Digest.check(w, r) {
		return
	}
	if s.opts.Intercept != nil && s.opts.Intercept(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := path.Clean("/" + r.URL.Path)
	name := strings.TrimPrefix(p, "/")
	if name == "" {
		name = "."
	}
	info, err := iofs.Stat(s.fsys, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	wantDir := strings.HasSuffix(r.URL.Path, "/")
	if info.IsDir() {
		if !wantDir {
			target := (&url.URL{Path: p + "/"}).EscapedPath()
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		s.listing(w, r, name)
		return
	}
	if wantDir {
		http.NotFound(w, r)
		return
	}
	s.file(w, r, name, info)
}

func (s *Server) file(w http.ResponseWriter, r *http.Request, name string, info iofs.FileInfo) {
	f, err := s.fsys.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		http.Error(w, "not seekable", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	if !s.opts.NoETag {
		h.Set("ETag", ETag(info))
	}
	mod := info.ModTime()
	if s.opts.NoLastModified {
		mod = time.Time{}
	}
	h.Set("Content-Type", "application/octet-stream")
	if s.opts.IgnoreRange {
		if !mod.IsZero() {
			h.Set("Last-Modified", mod.UTC().Format(http.TimeFormat))
		}
		h.Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.Copy(w, rs)
		return
	}
	http.ServeContent(w, r, name, mod, rs)
}

// ETag returns the strong ETag the server sends for info.
func ETag(info iofs.FileInfo) string {
	return fmt.Sprintf(`"%x-%x"`, info.ModTime().UnixNano(), info.Size())
}

func (s *Server) listing(w http.ResponseWriter, r *http.Request, dir string) {
	if s.opts.Flavor == NoListing {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ents, err := iofs.ReadDir(s.fsys, dir)
	if err != nil {
		http.Error(w, "cannot read", http.StatusInternalServerError)
		return
	}
	sort.SliceStable(ents, func(i, j int) bool { // directories first, like nginx
		if ents[i].IsDir() != ents[j].IsDir() {
			return ents[i].IsDir()
		}
		return ents[i].Name() < ents[j].Name()
	})
	urlPath := r.URL.Path
	var body, ct string
	switch s.opts.Flavor {
	case NginxJSON:
		body, ct = jsonListing(ents), "application/json"
	case NginxXML:
		body, ct = xmlListing(ents), "text/xml"
	case NginxHTML:
		body, ct = nginxHTML(urlPath, ents, true), "text/html"
	case NginxHTMLRounded:
		body, ct = nginxHTML(urlPath, ents, false), "text/html"
	case ApacheTable:
		body, ct = apacheTable(urlPath, ents), "text/html;charset=UTF-8"
	case ApachePre:
		body, ct = apachePre(urlPath, ents), "text/html;charset=UTF-8"
	case Lighttpd:
		body, ct = lighttpdHTML(urlPath, ents), "text/html; charset=utf-8"
	default:
		body, ct = genericHTML(urlPath, ents), "text/html; charset=utf-8"
	}
	if s.opts.ListingContentType != "" {
		ct = s.opts.ListingContentType
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, body)
}

func entInfo(e iofs.DirEntry) (size int64, mod time.Time) {
	if fi, err := e.Info(); err == nil {
		return fi.Size(), fi.ModTime().UTC()
	}
	return 0, time.Time{}
}

func href(e iofs.DirEntry) string {
	h := (&url.URL{Path: e.Name()}).EscapedPath()
	if strings.Contains(strings.SplitN(h, "/", 2)[0], ":") {
		h = "./" + h
	}
	if e.IsDir() {
		h += "/"
	}
	return h
}

func jsonListing(ents []iofs.DirEntry) string {
	var b strings.Builder
	b.WriteString("[\n")
	for i, e := range ents {
		size, mod := entInfo(e)
		typ := "file"
		if e.IsDir() {
			typ = "directory"
		}
		fmt.Fprintf(&b, `{ "name":%s, "type":%q, "mtime":%q`, strconv.Quote(e.Name()), typ, mod.Format(http.TimeFormat))
		if !e.IsDir() {
			fmt.Fprintf(&b, `, "size":%d`, size)
		}
		b.WriteString(" }")
		if i < len(ents)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("]\n")
	return b.String()
}

func xmlListing(ents []iofs.DirEntry) string {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\"?>\n<list>")
	for _, e := range ents {
		size, mod := entInfo(e)
		ts := mod.Format(time.RFC3339)
		if e.IsDir() {
			fmt.Fprintf(&b, `<directory mtime="%s">%s</directory>`, ts, html.EscapeString(e.Name()))
		} else {
			fmt.Fprintf(&b, `<file mtime="%s" size="%d">%s</file>`, ts, size, html.EscapeString(e.Name()))
		}
	}
	b.WriteString("</list>\n")
	return b.String()
}

func humanSize(n int64) string {
	switch {
	case n < 1<<10:
		return strconv.FormatInt(n, 10)
	case n < 1<<20:
		return fmt.Sprintf("%.1fK", float64(n)/(1<<10))
	case n < 1<<30:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1fG", float64(n)/(1<<30))
}

func nginxHTML(urlPath string, ents []iofs.DirEntry, exact bool) string {
	var b strings.Builder
	t := html.EscapeString(urlPath)
	fmt.Fprintf(&b, "<html>\r\n<head><title>Index of %s</title></head>\r\n<body>\r\n<h1>Index of %s</h1><hr><pre><a href=\"../\">../</a>\n", t, t)
	for _, e := range ents {
		size, mod := entInfo(e)
		name := e.Name()
		if e.IsDir() {
			name += "/"
		}
		sz := "-"
		if !e.IsDir() {
			sz = strconv.FormatInt(size, 10)
			if !exact {
				sz = humanSize(size)
			}
		}
		fmt.Fprintf(&b, "<a href=\"%s\">%s</a> %s %s %19s\n", html.EscapeString(href(e)), html.EscapeString(name), mod.Format("02-Jan-2006 15:04"), "", sz)
	}
	b.WriteString("</pre><hr></body>\r\n</html>\r\n")
	return b.String()
}

func apacheTable(urlPath string, ents []iofs.DirEntry) string {
	var b strings.Builder
	t := html.EscapeString(urlPath)
	fmt.Fprintf(&b, "<html><head><title>Index of %s</title></head><body>\n<h1>Index of %s</h1>\n<table id=\"indexlist\">\n", t, t)
	b.WriteString(`<tr class="indexhead"><th><a href="?C=N;O=D">Name</a></th><th><a href="?C=M;O=A">Last modified</a></th><th><a href="?C=S;O=A">Size</a></th></tr>` + "\n")
	b.WriteString(`<tr><td><img src="/icons/back.gif" alt="[PARENTDIR]"></td><td><a href="/">Parent Directory</a></td><td>&nbsp;</td><td align="right">  - </td></tr>` + "\n")
	for _, e := range ents {
		size, mod := entInfo(e)
		alt, sz := "[TXT]", humanSize(size)
		if e.IsDir() {
			alt, sz = "[DIR]", "-"
		}
		fmt.Fprintf(&b, `<tr><td><img src="/icons/x.gif" alt="%s"></td><td><a href="%s">%s</a></td><td align="right">%s  </td><td align="right">%s</td></tr>`+"\n",
			alt, html.EscapeString(href(e)), html.EscapeString(e.Name()), mod.Format("2006-01-02 15:04"), sz)
	}
	b.WriteString("</table>\n<address>Apache/2.4 (fake)</address></body></html>\n")
	return b.String()
}

func apachePre(urlPath string, ents []iofs.DirEntry) string {
	var b strings.Builder
	t := html.EscapeString(urlPath)
	fmt.Fprintf(&b, "<html><head><title>Index of %s</title></head><body>\n<h1>Index of %s</h1>\n<pre>", t, t)
	b.WriteString(`<img src="/icons/blank.gif" alt="Icon "> <a href="?C=N;O=D">Name</a> <a href="?C=M;O=A">Last modified</a> <a href="?C=S;O=A">Size</a><hr>`)
	b.WriteString(`<img src="/icons/back.gif" alt="[PARENTDIR]"> <a href="/">Parent Directory</a>   -   ` + "\n")
	for _, e := range ents {
		size, mod := entInfo(e)
		alt, sz := "[TXT]", humanSize(size)
		if e.IsDir() {
			alt, sz = "[DIR]", "-"
		}
		fmt.Fprintf(&b, `<img src="/icons/x.gif" alt="%s"> <a href="%s">%s</a>   %s  %s   `+"\n",
			alt, html.EscapeString(href(e)), html.EscapeString(e.Name()), mod.Format("2006-01-02 15:04"), sz)
	}
	b.WriteString("<hr></pre>\n<address>Apache/2.4 (fake)</address></body></html>\n")
	return b.String()
}

func lighttpdHTML(urlPath string, ents []iofs.DirEntry) string {
	var b strings.Builder
	t := html.EscapeString(urlPath)
	fmt.Fprintf(&b, "<html><head><title>Index of %s</title></head><body>\n<h2>Index of %s</h2>\n<table>\n<thead><tr><th class=\"n\">Name</th><th class=\"m\">Last Modified</th><th class=\"s\">Size</th><th class=\"t\">Type</th></tr></thead>\n<tbody>\n", t, t)
	b.WriteString(`<tr><td class="n"><a href="../">Parent Directory</a>/</td><td class="m">&nbsp;</td><td class="s">- &nbsp;</td><td class="t">Directory</td></tr>` + "\n")
	for _, e := range ents {
		size, mod := entInfo(e)
		name, sz, typ := html.EscapeString(e.Name()), lightSize(size), "application/octet-stream"
		if e.IsDir() {
			name, sz, typ = name+"</a>/", "- &nbsp;", "Directory"
		} else {
			name += "</a>"
		}
		fmt.Fprintf(&b, `<tr><td class="n"><a href="%s">%s</td><td class="m">%s</td><td class="s">%s</td><td class="t">%s</td></tr>`+"\n",
			html.EscapeString(href(e)), name, mod.Format("2006-Jan-02 15:04:05"), sz, typ)
	}
	b.WriteString("</tbody></table><div class=\"foot\">lighttpd (fake)</div></body></html>\n")
	return b.String()
}

func genericHTML(urlPath string, ents []iofs.DirEntry) string {
	var b strings.Builder
	t := html.EscapeString(urlPath)
	fmt.Fprintf(&b, "<!DOCTYPE HTML><html><head><title>Directory listing for %s</title></head><body>\n<h1>Directory listing for %s</h1><hr><ul>\n", t, t)
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() {
			name += "/"
		}
		fmt.Fprintf(&b, "<li><a href=\"%s\">%s</a></li>\n", html.EscapeString(href(e)), html.EscapeString(name))
	}
	b.WriteString("</ul><hr></body></html>\n")
	return b.String()
}

func lightSize(n int64) string {
	if n < 1<<10 {
		return strconv.FormatInt(n, 10) + ".0B"
	}
	return humanSize(n)
}
