package http

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"log/slog"
	nethttp "net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync/atomic"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http/internal/index"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
)

// FS is a read-only file system over a web server's directory listing. It is
// safe for concurrent use. Create one with [Dial] or fs.Open.
type FS struct {
	*root

	// dir is the io/fs path of this view's root inside the served
	// directory, "" for the whole of it.
	dir string

	// owner is true for the FS returned by Dial; closing it closes the
	// shared client. Views from Sub do not own it.
	owner bool
}

// root is the state shared by an FS and its Sub views.
type root struct {
	c      *httpx.Client
	base   *url.URL // directory URL, path ends in "/", no user info or query
	set    settings
	log    logx.Logger
	closed atomic.Bool
}

var (
	_ pfs.FS          = (*FS)(nil)
	_ pfs.ReadFileFS  = (*FS)(nil)
	_ pfs.ReadDirFS   = (*FS)(nil)
	_ pfs.StatFS      = (*FS)(nil)
	_ pfs.SubFS       = (*FS)(nil)
	_ pfs.TypedStatFS = (*FS)(nil)
)

// Dial opens the directory at rawURL, an http or https URL, the way [pfs.Open]
// does: the query parameters are the url tags of [Options], and opts apply
// after them in the order given. opts mix this package's [Option] values with
// [pfs.WithCredentials] and [pfs.WithLogger]; an option for another kind of
// file system fails with [pfs.ErrOptionKind]. Dial fetches the listing once
// to check that the server provides one. The URL may name a directory without
// the trailing slash if the server redirects to it. User name and password
// in the URL are used as credentials when no provider is given.
func Dial(ctx context.Context, rawURL string, opts ...pfs.OpenOption) (*FS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never echo the URL: it may carry a password
		}
		return nil, fmt.Errorf("http: parse URL: %w", err)
	}
	kind := strings.ToLower(u.Scheme)
	if kind != "http" && kind != "https" {
		return nil, fmt.Errorf("http: URL %q: scheme must be http or https: %w", u.Redacted(), pfs.ErrInvalid)
	}
	cfg, err := pfs.NewOpenConfig(kind, opts...)
	if err != nil {
		return nil, err
	}
	return open(ctx, u, cfg)
}

// dial opens baseURL with fully decoded options.
func dial(ctx context.Context, baseURL string, o Options) (*FS, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("http: parse URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("http: URL %q: scheme must be http or https: %w", u.Redacted(), pfs.ErrInvalid)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("http: URL %q has no host: %w", u.Redacted(), pfs.ErrInvalid)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, fmt.Errorf("http: URL %q has a query; pass settings in Options: %w", u.Redacted(), pfs.ErrInvalid)
	}
	set, err := o.resolved()
	if err != nil {
		return nil, err
	}
	probe := *u
	probe.User, probe.Fragment = nil, ""
	if probe.Path == "" {
		probe.Path = "/"
	}
	if set.InsecureSkipVerify {
		httpx.WarnInsecureTLS(ctx, set.log, &probe)
	}
	if set.AllowInsecureAuth {
		httpx.WarnInsecureAuth(ctx, set.log)
	}
	c, err := newClient(set, u)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	r := &root{c: c, set: set, log: set.log}
	l, err := r.fetchListing(ctx, &probe)
	if err != nil {
		r.c.CloseIdleConnections()
		var he *httpx.Error
		if errors.As(err, &he) && (he.Status == nethttp.StatusForbidden || he.Status == nethttp.StatusNotFound) {
			return nil, fmt.Errorf("http: %s: directory listing disabled or not found: %w", u.Redacted(), err)
		}
		return nil, fmt.Errorf("http: %s: %w", u.Redacted(), err)
	}
	if !strings.HasSuffix(l.final.Path, "/") {
		r.c.CloseIdleConnections()
		return nil, fmt.Errorf("http: %s is not a directory (no trailing slash): %w", u.Redacted(), pfs.ErrInvalid)
	}
	r.base = l.final
	if r.log.Enabled(ctx, slog.LevelDebug) {
		r.log.Debug(ctx, "http: dialed", slog.String(logx.KeyURL, logx.URL(r.base)), slog.String("format", l.kind.String()), slog.String("flavor", l.flavor.String()))
	}
	return &FS{root: r, owner: true}, nil
}

// Type returns "http".
func (f *FS) Type() string { return "http" }

// Close releases idle connections. It does nothing on views from Sub. Later
// calls on the FS and its files fail with fs.ErrClosed.
func (f *FS) Close() error {
	if f.owner && f.closed.CompareAndSwap(false, true) {
		f.c.CloseIdleConnections()
	}
	return nil
}

// Sub returns a view of the subdirectory dir. It does not contact the server.
func (f *FS) Sub(dir string) (iofs.FS, error) {
	if !iofs.ValidPath(dir) {
		return nil, &pfs.PathError{Op: "sub", Path: dir, Err: pfs.ErrInvalid}
	}
	if dir == "." {
		return &FS{root: f.root, dir: f.dir}, nil
	}
	return &FS{root: f.root, dir: path.Join(f.dir, dir)}, nil
}

// join returns the path of name below the served directory.
func (f *FS) join(name string) string {
	if f.dir == "" {
		return name
	}
	if name == "." {
		return f.dir
	}
	return f.dir + "/" + name
}

// urlFor returns the URL of name; dir adds a trailing slash.
func (f *FS) urlFor(name string, dir bool) *url.URL {
	u := *f.base
	p := f.base.Path
	if full := f.join(name); full != "." && full != "" {
		p += full
	}
	if dir && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	u.Path, u.RawPath = p, ""
	return &u
}

// begin checks the preconditions common to every operation.
func (f *FS) begin(ctx context.Context, op, name string) error {
	if !iofs.ValidPath(name) {
		return &pfs.PathError{Op: op, Path: name, Err: pfs.ErrInvalid}
	}
	if f.closed.Load() {
		return &pfs.PathError{Op: op, Path: name, Err: pfs.ErrClosed}
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return &pfs.PathError{Op: op, Path: name, Err: err}
		}
	}
	return nil
}

func pathErr(op, name string, err error) error {
	if err == nil {
		return nil
	}
	var pe *pfs.PathError
	if errors.As(err, &pe) {
		return err
	}
	return &pfs.PathError{Op: op, Path: name, Err: err}
}

// noCtx is the nil context the plain methods pass to the Context methods.
// A nil context means no cancellation and no deadline.
var noCtx context.Context

// Open opens the named file or directory. It is OpenContext with a nil
// context.
func (f *FS) Open(name string) (iofs.File, error) {
	file, err := f.OpenContext(noCtx, name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

// OpenContext opens the named file or directory. A file is opened with one
// HEAD request, which records its size and validators.
func (f *FS) OpenContext(ctx context.Context, name string) (pfs.File, error) {
	info, err := f.StatContext(ctx, name)
	if err != nil {
		return nil, pathErr("open", name, err)
	}
	fi := info.(*fileInfo)
	if fi.IsDir() {
		return &dir{fsys: f, name: name, info: fi}, nil
	}
	u := f.urlFor(name, false)
	return &file{fsys: f, name: name, info: fi, rr: httpx.NewRangeReader(f.c, u, fi.size, validatorOf(fi))}, nil
}

// Stat returns file info for name. It is StatContext with a nil context.
func (f *FS) Stat(name string) (pfs.FileInfo, error) { return f.StatContext(noCtx, name) }

// StatTyped is Stat tagged with Type.
func (f *FS) StatTyped(name string) (pfs.TypedFileInfo, error) {
	fi, err := f.StatContext(noCtx, name)
	if err != nil {
		return nil, err
	}
	return pfs.WithFSType(fi, f.Type()), nil
}

// StatContext returns file info for name.
//
// The root is a directory without a request. Anything else costs one HEAD on
// the name without a trailing slash: a redirect to the same URL plus "/"
// means a directory, 404 or 410 means fs.ErrNotExist, and other 2xx means a
// file whose size comes from Content-Length and times from Last-Modified.
// The ETag is kept as sent. A server that answers 200 with HTML for a name,
// and also for the name with a slash, is asked for the listing to tell the
// two apart.
func (f *FS) StatContext(ctx context.Context, name string) (pfs.FileInfo, error) {
	if err := f.begin(ctx, "stat", name); err != nil {
		return nil, err
	}
	if name == "." {
		return &fileInfo{name: ".", mode: modeDir}, nil
	}
	u := f.urlFor(name, false)
	resp, err := f.head(ctx, u)
	if err != nil {
		if errors.Is(err, httpx.ErrRedirect) && f.isDirectory(ctx, name) {
			// The server redirects to name/ but names a host we refuse to
			// follow (nginx behind a port mapping drops the port). The
			// listing at name/ tells us it is a directory.
			return &fileInfo{name: path.Base(name), mode: modeDir}, nil
		}
		return nil, pathErr("stat", name, err)
	}
	base := path.Base(name)
	if resp.Request.URL.Path == u.Path+"/" {
		_ = resp.Body.Close()
		return &fileInfo{name: base, mode: modeDir}, nil
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == nethttp.StatusMethodNotAllowed || resp.StatusCode == nethttp.StatusNotImplemented:
		return f.statByRange(ctx, name, base, u)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return nil, pathErr("stat", name, httpx.StatusError(resp))
	}
	fi, err := f.infoFromHeaders(base, resp)
	if err != nil {
		return f.statByRange(ctx, name, base, u)
	}
	if isHTML(resp.Header.Get("Content-Type")) && f.isDirectory(ctx, name) {
		return &fileInfo{name: base, mode: modeDir}, nil
	}
	return fi, nil
}

func isHTML(ct string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/html")
}

// isDirectory reports whether name+"/" answers with a listing.
func (f *FS) isDirectory(ctx context.Context, name string) bool {
	resp, err := f.head(ctx, f.urlFor(name, true))
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	if resp.StatusCode != nethttp.StatusOK {
		return false
	}
	_, err = f.listDir(ctx, name)
	return err == nil
}

func (f *FS) head(ctx context.Context, u *url.URL) (*nethttp.Response, error) {
	req, err := nethttp.NewRequest(nethttp.MethodHead, u.String(), nil)
	if err != nil {
		return nil, err
	}
	return f.c.Do(bg(ctx), req)
}

func (f *FS) infoFromHeaders(name string, resp *nethttp.Response) (*fileInfo, error) {
	if resp.ContentLength < 0 {
		return nil, errors.New("http: response has no Content-Length")
	}
	return f.fileInfoOf(name, resp.ContentLength, resp), nil
}

func (f *FS) fileInfoOf(name string, size int64, resp *nethttp.Response) *fileInfo {
	fi := &fileInfo{name: name, size: size, mode: modeFile}
	fi.attr.SizeExact = true
	fi.attr.ETag = resp.Header.Get("ETag")
	fi.attr.ContentType = resp.Header.Get("Content-Type")
	if t, err := httpx.ParseHTTPDate(resp.Header.Get("Last-Modified")); err == nil {
		fi.mod, fi.attr.LastModified = t.UTC(), t.UTC()
	}
	return fi
}

// statByRange learns a file's size from a one-byte Range request, for
// servers that refuse HEAD or omit Content-Length.
func (f *FS) statByRange(ctx context.Context, name, base string, u *url.URL) (pfs.FileInfo, error) {
	req, err := nethttp.NewRequest(nethttp.MethodGet, u.String(), nil)
	if err != nil {
		return nil, pathErr("stat", name, err)
	}
	req.Header.Set("Range", "bytes=0-0")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := f.c.Do(bg(ctx), req)
	if err != nil {
		return nil, pathErr("stat", name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Request.URL.Path == u.Path+"/" {
		return &fileInfo{name: base, mode: modeDir}, nil
	}
	switch resp.StatusCode {
	case nethttp.StatusPartialContent:
		if _, _, total, err := httpx.ParseContentRange(resp.Header.Get("Content-Range")); err == nil && total >= 0 {
			return f.fileInfoOf(base, total, resp), nil
		}
	case nethttp.StatusOK:
		if resp.ContentLength >= 0 {
			return f.fileInfoOf(base, resp.ContentLength, resp), nil
		}
	default:
		return nil, pathErr("stat", name, httpx.StatusError(resp))
	}
	return nil, pathErr("stat", name, errors.New("http: server does not report the file size"))
}

// ReadDir reads the named directory. It is ReadDirContext with a nil context.
func (f *FS) ReadDir(name string) ([]pfs.DirEntry, error) { return f.ReadDirContext(noCtx, name) }

// ReadDirContext reads the named directory, sorted by name.
//
// One GET returns names, types, sizes and times together, so entries cost no
// further requests. Their sizes are exact only if Attr.SizeExact says so.
// Entries the server marks as neither file nor directory are left out.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]pfs.DirEntry, error) {
	if err := f.begin(ctx, "readdir", name); err != nil {
		return nil, err
	}
	l, err := f.listDir(ctx, name)
	if err != nil {
		return nil, pathErr("readdir", name, err)
	}
	return l, nil
}

// listDir fetches and parses the listing of name.
func (f *FS) listDir(ctx context.Context, name string) ([]pfs.DirEntry, error) {
	l, err := f.fetchListing(ctx, f.urlFor(name, true))
	if err != nil {
		return nil, err
	}
	out := make([]pfs.DirEntry, 0, len(l.entries))
	infos := make([]fileInfo, len(l.entries)) // one allocation for all entries
	for i, e := range l.entries {
		if e.Other {
			continue
		}
		fi := &infos[i]
		fillInfo(fi, e, l.kind)
		if f.set.StatMissing && !e.Dir && !e.SizeExact {
			out = append(out, &lazyEntry{fsys: f, path: path.Join(name, e.Name), listed: fi})
			continue
		}
		out = append(out, fi)
	}
	slices.SortFunc(out, func(a, b pfs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// ReadFile reads the named file. It is ReadFileContext with a nil context.
func (f *FS) ReadFile(name string) ([]byte, error) { return f.ReadFileContext(noCtx, name) }

// ReadFileContext reads the named file in Range-sized pieces. It fails with
// an error matching [io/fs.ErrInvalid] when the file is larger than
// Options.MaxReadFile, before reading it.
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	h, err := f.OpenContext(ctx, name)
	if err != nil {
		return nil, pathErr("readfile", name, err)
	}
	defer func() { _ = h.Close() }()
	fl, ok := h.(*file)
	if !ok {
		return nil, &pfs.PathError{Op: "readfile", Path: name, Err: pfs.ErrInvalid}
	}
	limit := f.set.MaxReadFile
	if fl.info.size > limit {
		return nil, pathErr("readfile", name, fmt.Errorf("http: %w: file is %d bytes, Options.MaxReadFile is %d", pfs.ErrFileTooLarge, fl.info.size, limit))
	}
	var out []byte
	chunk := make([]byte, min(f.set.MaxRangeBytes, 1<<20))
	for off := int64(0); off < fl.info.size; {
		n, err := fl.ReadAtContext(ctx, chunk, off)
		if int64(len(out))+int64(n) > limit {
			return nil, pathErr("readfile", name, fmt.Errorf("http: %w: more than Options.MaxReadFile (%d) bytes", pfs.ErrFileTooLarge, limit))
		}
		out = append(out, chunk[:n]...)
		off += int64(n)
		if err != nil {
			if errors.Is(err, io.EOF) && off >= fl.info.size {
				break
			}
			return nil, pathErr("readfile", name, err)
		}
	}
	return out, nil
}

// listing is a parsed directory listing.
type listing struct {
	entries []index.Entry
	kind    index.Kind
	flavor  index.Flavor
	final   *url.URL // URL the listing came from, after redirects
}

// fetchListing GETs u and parses the page.
func (r *root) fetchListing(ctx context.Context, u *url.URL) (*listing, error) {
	l, err := r.getListing(ctx, u, r.set.Format)
	if err != nil {
		return nil, err
	}
	if r.set.ProbeJSONQuery && r.set.Format == FormatAuto && l.kind == index.KindHTML {
		q := *l.final
		q.RawQuery = "json"
		if jl, err := r.getListing(ctx, &q, FormatJSON); err == nil {
			jl.final = l.final
			return jl, nil
		}
	}
	return l, nil
}

func (r *root) getListing(ctx context.Context, u *url.URL, f Format) (*listing, error) {
	req, err := nethttp.NewRequest(nethttp.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", f.accept())
	resp, err := r.c.Do(bg(ctx), req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != nethttp.StatusOK {
		return nil, httpx.StatusError(resp)
	}
	br := bufio.NewReaderSize(resp.Body, 4096)
	head, _ := br.Peek(512)
	kind := f.kind()
	if kind == index.KindUnknown {
		kind = index.Detect(resp.Header.Get("Content-Type"), head)
	}
	final := *resp.Request.URL
	final.RawQuery, final.Fragment, final.User = "", "", nil
	l := &listing{kind: kind, final: &final}
	lim := r.set.limits()
	switch kind {
	case index.KindJSON:
		l.entries, err = index.ParseJSON(br, lim)
	case index.KindXML:
		l.entries, err = index.ParseXML(br, lim)
	case index.KindHTML:
		dirPath := final.Path
		if !strings.HasSuffix(dirPath, "/") {
			dirPath += "/"
		}
		l.entries, l.flavor, err = index.ParseHTML(br, dirPath, r.set.loc, lim)
	default:
		err = fmt.Errorf("%w: content type %q", ErrNotListing, resp.Header.Get("Content-Type"))
	}
	if err != nil {
		return nil, fmt.Errorf("http: %s: %w", u.Redacted(), err)
	}
	if r.log.Enabled(ctx, slog.LevelDebug) {
		r.log.Debug(ctx, "http: listing", slog.String(logx.KeyURL, logx.URL(u)), slog.String("kind", kind.String()), slog.String("flavor", l.flavor.String()), slog.Int("entries", len(l.entries)))
	}
	return l, nil
}

// bg returns ctx, or context.Background for the nil context.
func bg(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// validatorOf returns what guards reads of the file described by fi.
func validatorOf(fi *fileInfo) httpx.Validator {
	v := httpx.Validator{LastModified: fi.attr.LastModified}
	if tag, weak, ok := httpx.ParseETag(fi.attr.ETag); ok {
		v.ETag, v.Weak = tag, weak
	}
	return v
}

// newClient builds the HTTP client for set. Credentials come from the
// provider, else from the password in u.
func newClient(s settings, u *url.URL) (*httpx.Client, error) {
	var auth *httpx.Auth
	creds := s.creds
	if creds == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			creds = pfs.StaticCredentials(pfs.Credentials{Username: u.User.Username(), Password: pw})
		}
	}
	if creds != nil || s.BearerToken != nil {
		auth = &httpx.Auth{URL: s.reqURL, Name: s.name, Credentials: creds, Bearer: s.BearerToken, AllowInsecureAuth: s.AllowInsecureAuth}
	}
	return httpx.New(httpx.Config{
		TLSConfig: s.tlsConfig(), Trust: s.trust, Proxy: s.Proxy, Transport: s.Transport,
		DialTimeout: s.DialTimeout, TLSHandshakeTimeout: s.TLSHandshakeTimeout,
		ResponseHeaderTimeout: s.ResponseHeaderTimeout, StallTimeout: s.StallTimeout,
		RetryTimeout: s.RetryTimeout, MaxConnsPerHost: s.MaxConnsPerHost, MaxInFlight: s.MaxInFlight,
		MaxRedirects: s.MaxRedirects, UserAgent: s.UserAgent, Auth: auth, Logger: s.log,
	})
}
