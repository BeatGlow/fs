package http

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http/internal/index"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
)

// FS is a read-only file system over a web server's directory listing. It is
// safe for concurrent use. Create one with [Dial] or [fs.Open].
type FS struct {
	*root

	// dir is the [io/fs] path of this view's root inside the served
	// directory, "" for the whole of it.
	dir string

	// owner is true for the FS returned by [Dial]; closing it closes the
	// shared client. Views from [FS.Sub] do not own it.
	owner bool
}

// root is the state shared by an FS and its Sub views.
type root struct {
	c      *httpx.Client
	base   *url.URL // directory URL, path ends in "/", no user info or query
	set    settings
	log    logx.Logger
	closed atomic.Bool
	done   chan struct{} // closed with the FS, to wake Open calls waiting for a slot
	slots  *httpx.Slots  // MaxOpenFiles
	state  *statex.Reporter
}

var (
	_ fs.FS          = (*FS)(nil)
	_ fs.ReadFileFS  = (*FS)(nil)
	_ fs.ReadDirFS   = (*FS)(nil)
	_ fs.StatFS      = (*FS)(nil)
	_ fs.SubFS       = (*FS)(nil)
	_ fs.TypedStatFS = (*FS)(nil)
	_ fs.Pinger      = (*FS)(nil)
)

// Dial opens the directory at rawURL, an http or https URL, the way [fs.Open]
// does: the query parameters are the url tags of [Options], and opts apply
// after them in the order given. opts mix this package's [Option] values with
// [fs.WithCredentials] and [fs.WithLogger]; an option for another kind of
// file system fails with [fs.ErrOptionKind]. Dial fetches the listing once
// to check that the server provides one. The URL may name a directory without
// the trailing slash if the server redirects to it. User name and password
// in the URL are used as credentials when no provider is given.
func Dial(ctx context.Context, rawURL string, opts ...fs.OpenOption) (*FS, error) {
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
		return nil, fmt.Errorf("http: URL %q: scheme must be http or https: %w", u.Redacted(), fs.ErrInvalid)
	}
	cfg, err := fs.NewOpenConfig(kind, opts...)
	if err != nil {
		return nil, err
	}
	return open(ctx, u, cfg)
}

// dial opens baseURL with fully decoded options.
//
// It reports the state to o.state: connecting, then connected, or the state
// the failure implies followed by closed.
func dial(ctx context.Context, baseURL string, o Options) (*FS, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("http: parse URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("http: URL %q: scheme must be http or https: %w", u.Redacted(), fs.ErrInvalid)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("http: URL %q has no host: %w", u.Redacted(), fs.ErrInvalid)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, fmt.Errorf("http: URL %q has a query; pass settings in Options: %w", u.Redacted(), fs.ErrInvalid)
	}
	set, err := o.resolved()
	if err != nil {
		return nil, err
	}
	set.state.Set(fs.StateConnecting, nil)
	f, err := dialRoot(ctx, u, set)
	if err != nil {
		set.state.Set(httpx.FailState(err), err)
		set.state.Close()
		return nil, err
	}
	// Only now do later requests report their own outcome, so the requests
	// of the open are judged by the open as a whole.
	f.c.SetState(set.state)
	set.state.Set(fs.StateConnected, nil)
	return f, nil
}

// dialRoot is dial after the options are checked.
func dialRoot(ctx context.Context, u *url.URL, set settings) (*FS, error) {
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
	r := &root{c: c, set: set, log: set.log, done: make(chan struct{}), slots: httpx.NewSlots(set.MaxOpenFiles), state: set.state}
	l, err := r.fetchListing(ctx, &probe)
	if err != nil {
		r.c.CloseIdleConnections()
		var he *httpx.Error
		if errors.As(err, &he) && (he.Status == http.StatusForbidden || he.Status == http.StatusNotFound) {
			return nil, fmt.Errorf("http: %s: directory listing disabled or not found: %w", u.Redacted(), err)
		}
		return nil, fmt.Errorf("http: %s: %w", u.Redacted(), err)
	}
	if !strings.HasSuffix(l.final.Path, "/") {
		r.c.CloseIdleConnections()
		return nil, fmt.Errorf("http: %s is not a directory (no trailing slash): %w", u.Redacted(), fs.ErrInvalid)
	}
	r.base = l.final
	if r.log.Enabled(ctx, slog.LevelDebug) {
		r.log.Debug(ctx, "http: dialed", slog.String(logx.KeyURL, logx.URL(r.base)), slog.String("format", l.kind.String()), slog.String("flavor", l.flavor.String()))
	}
	return &FS{root: r, owner: true}, nil
}

// Type returns "http".
func (f *FS) Type() string { return "http" }

// Close releases idle connections and reports [fs.StateClosed] to the
// function of [fs.WithStateFunc], once. It does nothing on views from
// [FS.Sub]. Later calls on the FS and its files fail with [fs.ErrClosed].
func (f *FS) Close() error {
	if f.owner && f.closed.CompareAndSwap(false, true) {
		close(f.done)
		f.c.CloseIdleConnections()
		f.state.Close()
	}
	return nil
}

// Ping sends one HEAD request for the served directory's URL and discards
// the answer. HEAD moves no body and every web server handles it, which
// makes it the cheapest request that proves the server answers. It goes
// through the same path as any other request, so credentials, redirects and
// certificate trust apply. Any HTTP status, a 404 or 405 included, shows the
// server answers and gives a nil error; a 401 that the credentials provider
// could not resolve is an error that matches [fs.ErrAuth]. The whole call
// takes no longer than [Options.ResponseHeaderTimeout] (default 30s) or ctx,
// whichever ends first; a nil ctx means no cancellation beyond the timeout.
// On a closed FS the error matches [fs.ErrClosed]. Other errors are a
// [*fs.PathError] with operation "ping" and path ".". The outcome updates
// the state reported to [fs.WithStateFunc].
func (f *FS) Ping(ctx context.Context) error {
	if err := f.begin(ctx, "ping", "."); err != nil {
		return err
	}
	if err := f.c.Ping(ctx, http.MethodHead, f.urlFor(".", true), f.set.ResponseHeaderTimeout); err != nil {
		return pathErr("ping", ".", err)
	}
	return nil
}

// Sub returns a view of the subdirectory dir. It does not contact the server.
func (f *FS) Sub(dir string) (gofs.FS, error) {
	if !gofs.ValidPath(dir) {
		return nil, &fs.PathError{Op: "sub", Path: dir, Err: fs.ErrInvalid}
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
	if !gofs.ValidPath(name) {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	if f.closed.Load() {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrClosed}
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return &fs.PathError{Op: op, Path: name, Err: err}
		}
	}
	return nil
}

func pathErr(op, name string, err error) error {
	if err == nil {
		return nil
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return err
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

// noCtx is the nil context the plain methods pass to the Context methods.
// A nil context means no cancellation and no deadline.
var noCtx context.Context

// Open opens the named file or directory. It is [FS.OpenContext] with a nil
// context.
func (f *FS) Open(name string) (gofs.File, error) {
	file, err := f.OpenContext(noCtx, name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

// OpenContext opens the named file or directory. A file is opened with one
// HEAD request, which records its size and validators. A regular file holds
// an open slot (see [Options.MaxOpenFiles]) until it is closed; Open waits
// for one until ctx ends.
func (f *FS) OpenContext(ctx context.Context, name string) (fs.File, error) {
	info, err := f.StatContext(ctx, name)
	if err != nil {
		return nil, pathErr("open", name, err)
	}
	fi := info.(*fileInfo)
	if fi.IsDir() {
		return &dir{fsys: f, name: name, info: fi}, nil
	}
	if err := f.slots.Acquire(ctx, f.done); err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	u := f.urlFor(name, false)
	return &file{fsys: f, name: name, info: fi, rr: httpx.NewRangeReader(f.c, u, fi.size, validatorOf(fi))}, nil
}

// Stat returns file info for name. It is [FS.StatContext] with a nil context.
func (f *FS) Stat(name string) (fs.FileInfo, error) { return f.StatContext(noCtx, name) }

// StatTyped is [FS.Stat] tagged with [FS.Type].
func (f *FS) StatTyped(name string) (fs.TypedFileInfo, error) {
	fi, err := f.StatContext(noCtx, name)
	if err != nil {
		return nil, err
	}
	return fs.WithFSType(fi, f.Type()), nil
}

// StatContext returns file info for name.
//
// The root is a directory without a request. Anything else costs one HEAD on
// the name without a trailing slash: a redirect to the same URL plus "/"
// means a directory, 404 or 410 means [fs.ErrNotExist], and other 2xx means a
// file whose size comes from Content-Length and times from Last-Modified.
// The ETag is kept as sent. A server that answers 200 with HTML for a name,
// and also for the name with a slash, is asked for the listing to tell the
// two apart.
func (f *FS) StatContext(ctx context.Context, name string) (fs.FileInfo, error) {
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
	case resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented:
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
	if resp.StatusCode != http.StatusOK {
		return false
	}
	_, err = f.listDir(ctx, name)
	return err == nil
}

func (f *FS) head(ctx context.Context, u *url.URL) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodHead, u.String(), nil)
	if err != nil {
		return nil, err
	}
	return f.c.Do(bg(ctx), req)
}

func (f *FS) infoFromHeaders(name string, resp *http.Response) (*fileInfo, error) {
	if resp.ContentLength < 0 {
		return nil, errors.New("http: response has no Content-Length")
	}
	return f.fileInfoOf(name, resp.ContentLength, resp), nil
}

func (f *FS) fileInfoOf(name string, size int64, resp *http.Response) *fileInfo {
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
func (f *FS) statByRange(ctx context.Context, name, base string, u *url.URL) (fs.FileInfo, error) {
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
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
	case http.StatusPartialContent:
		if _, _, total, err := httpx.ParseContentRange(resp.Header.Get("Content-Range")); err == nil && total >= 0 {
			return f.fileInfoOf(base, total, resp), nil
		}
	case http.StatusOK:
		if resp.ContentLength >= 0 {
			return f.fileInfoOf(base, resp.ContentLength, resp), nil
		}
	default:
		return nil, pathErr("stat", name, httpx.StatusError(resp))
	}
	return nil, pathErr("stat", name, errors.New("http: server does not report the file size"))
}

// ReadDir reads the named directory. It is [FS.ReadDirContext] with a nil
// context.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	return f.ReadDirContext(noCtx, name)
}

// ReadDirContext reads the named directory, sorted by name.
//
// One GET returns names, types, sizes and times together, so entries cost no
// further requests. Their sizes are exact only if Attr.SizeExact says so.
// Entries the server marks as neither file nor directory are left out.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]fs.DirEntry, error) {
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
func (f *FS) listDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	l, err := f.fetchListing(ctx, f.urlFor(name, true))
	if err != nil {
		return nil, err
	}
	out := make([]fs.DirEntry, 0, len(l.entries))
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
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// ReadFile reads the named file. It is [FS.ReadFileContext] with a nil context.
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
		return nil, &fs.PathError{Op: "readfile", Path: name, Err: fs.ErrInvalid}
	}
	limit := f.set.MaxReadFile
	if fl.info.size > limit {
		return nil, pathErr("readfile", name, fmt.Errorf("http: %w: file is %d bytes, Options.MaxReadFile is %d", fs.ErrFileTooLarge, fl.info.size, limit))
	}
	var out []byte
	chunk := make([]byte, min(f.set.MaxRangeBytes, 1<<20))
	for off := int64(0); off < fl.info.size; {
		n, err := fl.ReadAtContext(ctx, chunk, off)
		if int64(len(out))+int64(n) > limit {
			return nil, pathErr("readfile", name, fmt.Errorf("http: %w: more than Options.MaxReadFile (%d) bytes", fs.ErrFileTooLarge, limit))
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
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", f.accept())
	resp, err := r.c.Do(bg(ctx), req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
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
		l.entries, l.flavor, err = index.ParseHTMLAt(br, &final, r.set.loc, lim)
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

// bg returns ctx, or [context.Background] for the nil context.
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
			creds = fs.StaticCredentials(fs.Credentials{Username: u.User.Username(), Password: pw})
		}
	}
	if creds != nil || s.BearerToken != nil {
		auth = &httpx.Auth{URL: s.reqURL, Name: s.name, Credentials: creds, Bearer: s.BearerToken, AllowInsecureAuth: s.AllowInsecureAuth}
	}
	return httpx.New(httpx.Config{
		TLSConfig: s.tlsConfig(), Trust: s.trust, Address: s.addr, Origin: u, Proxy: s.Proxy, Transport: s.Transport,
		DialTimeout: s.DialTimeout, TLSHandshakeTimeout: s.TLSHandshakeTimeout,
		ResponseHeaderTimeout: s.ResponseHeaderTimeout, StallTimeout: s.StallTimeout,
		RetryTimeout: s.RetryTimeout, MaxConnsPerHost: s.MaxConnsPerHost, MaxInFlight: s.MaxInFlight,
		MaxRedirects: s.MaxRedirects, UserAgent: s.UserAgent, Auth: auth, Logger: s.log,
	})
}
