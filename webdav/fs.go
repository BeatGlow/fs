package webdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
)

var _ fs.Pinger = (*FS)(nil)

// core is the state shared by an FS and its views.
type core struct {
	client *httpx.Client
	opts   Options
	log    logx.Logger
	base   *url.URL // wire URL of the root collection; the path ends in "/"

	ctx    context.Context // ends when the FS is closed
	cancel context.CancelFunc
	once   sync.Once
	closed atomic.Bool
	slots  *httpx.Slots // MaxOpenFiles
	state  *statex.Reporter

	syncMu      sync.Mutex
	syncSupport map[string]bool // collection URL -> advertises sync-collection
}

// FS is a read-only view of a WebDAV collection. It is safe for concurrent
// use. Create one with [Dial].
type FS struct {
	c      *core
	prefix string // directory of this view inside the root, "" for the root
	sub    bool   // a view made by Sub; closing it does nothing
}

// Dial connects to the collection at rawURL and returns a file system
// whose root is that collection. rawURL has the scheme webdav, webdavs,
// http or https; webdav and http use plain HTTP, webdavs and https use TLS.
// Userinfo in the URL names the user for the credentials provider and, with
// a password and no provider, supplies a static credential.
//
// Dial sends OPTIONS to the base URL and requires a DAV header that lists
// class 1. A server that rejects OPTIONS with 405 or 501 gets a PROPFIND
// with Depth 0 instead. ctx bounds only this probe. Call [FS.Close] to
// release idle connections.
//
// Dial treats URL and options as [github.com/BeatGlow/fs.Open] does: the query
// parameters are the url tags of [Options], and opts apply after them in the
// order given. opts mix this package's [Option] values with
// [github.com/BeatGlow/fs.WithCredentials] and
// [github.com/BeatGlow/fs.WithLogger]; an option for another kind of file
// system fails with [github.com/BeatGlow/fs.ErrOptionKind].
func Dial(ctx context.Context, rawURL string, opts ...fs.OpenOption) (*FS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("webdav: bad URL: %w", errors.Unwrap(err))
	}
	// Options of this package list "webdav" and "webdavs"; Dial also takes
	// http and https URLs, so it always checks against "webdav".
	cfg, err := fs.NewOpenConfig("webdav", opts...)
	if err != nil {
		return nil, err
	}
	return openKind(ctx, u, cfg, "webdav")
}

// dialOptions is [Dial] with the options already collected.
func dialOptions(ctx context.Context, baseURL string, opts Options) (*FS, error) {
	o, err := opts.resolved()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("webdav: bad URL: %w", errors.Unwrap(err))
	}
	base, err := wireURL(u)
	if err != nil {
		return nil, err
	}
	if o.creds == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			o.creds = fs.StaticCredentials(fs.Credentials{Username: u.User.Username(), Password: pw})
		}
	}
	// The file system reports connecting, then connected, or the state the
	// failure implies followed by closed.
	o.state.Set(fs.StateConnecting, nil)
	cfg := o.httpConfig()
	cfg.Origin = base // wire URL: webdav and webdavs are http and https here
	client, err := httpx.New(cfg)
	if err != nil {
		o.state.Set(fs.StateUnreachable, err)
		o.state.Close()
		return nil, fmt.Errorf("webdav: %w", err)
	}
	c := &core{client: client, opts: o, base: base, log: o.log, slots: httpx.NewSlots(o.MaxOpenFiles), state: o.state}
	if o.InsecureSkipVerify {
		httpx.WarnInsecureTLS(ctx, c.log, base)
	}
	if o.AllowInsecureAuth {
		httpx.WarnInsecureAuth(ctx, c.log)
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	if err := c.probe(ctx); err != nil {
		o.state.Set(httpx.FailState(err), err)
		c.shutdown()
		return nil, err
	}
	// Only now do later requests report their own outcome, so the requests
	// of the probe are judged by the probe as a whole.
	client.SetState(o.state)
	o.state.Set(fs.StateConnected, nil)
	return &FS{c: c}, nil
}

// wireURL maps u to the URL requests are sent to: scheme http or https, no
// password, no query or fragment, and a path that ends in "/".
func wireURL(u *url.URL) (*url.URL, error) {
	w := &url.URL{Host: u.Host, Path: u.Path}
	switch strings.ToLower(u.Scheme) {
	case "webdav", "http":
		w.Scheme = "http"
	case "webdavs", "https":
		w.Scheme = "https"
	default:
		return nil, fmt.Errorf("webdav: unsupported URL scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errNoHost
	}
	if u.User != nil {
		w.User = url.User(u.User.Username()) // a hint for the credentials provider; the password never goes on
	}
	if !strings.HasSuffix(w.Path, "/") {
		w.Path += "/"
	}
	return w, nil
}

// probe checks that the server speaks WebDAV.
func (c *core) probe(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodOptions, c.base, nil, "")
	if err != nil {
		return fmt.Errorf("webdav: dial %s: %w", c.base.Redacted(), err)
	}
	status := resp.StatusCode
	dav := resp.Header.Values("Dav")
	drain(resp)
	switch {
	case status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented:
		return c.probePropfind(ctx)
	case status < 200 || status > 299:
		return fmt.Errorf("webdav: dial %s: %w", c.base.Redacted(), &Error{Op: http.MethodOptions, Path: c.base.EscapedPath(), Status: status})
	case !hasDAVClass1(dav):
		return fmt.Errorf("webdav: %s does not look like a WebDAV server (OPTIONS reply has no DAV class 1); for a plain HTTP directory listing use an http:// URL: %w", c.base.Redacted(), errors.ErrUnsupported)
	}
	return nil
}

// probePropfind is the fallback for servers that reject OPTIONS on
// collections: any 207 reply to a Depth 0 PROPFIND proves WebDAV.
func (c *core) probePropfind(ctx context.Context) error {
	const body = `<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><resourcetype/></prop></propfind>`
	resp, err := c.do(ctx, "PROPFIND", c.base, http.Header{"Depth": {"0"}, "Content-Type": {"application/xml"}}, body)
	if err != nil {
		return fmt.Errorf("webdav: dial %s: %w", c.base.Redacted(), err)
	}
	status := resp.StatusCode
	drain(resp)
	if status != http.StatusMultiStatus {
		return fmt.Errorf("webdav: dial %s: %w", c.base.Redacted(), &Error{Op: "PROPFIND", Path: c.base.EscapedPath(), Status: status})
	}
	return nil
}

// hasDAVClass1 reports whether a DAV header lists compliance class 1.
func hasDAVClass1(values []string) bool {
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			if strings.TrimSpace(tok) == "1" {
				return true
			}
		}
	}
	return false
}

// do sends a request and returns the response; the caller closes the body.
func (c *core) do(ctx context.Context, method string, u *url.URL, hdr http.Header, body string) (*http.Response, error) {
	req := &http.Request{Method: method, URL: u, Header: http.Header{}, Host: u.Host}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if body != "" {
		req.Body = io.NopCloser(strings.NewReader(body))
		req.ContentLength = int64(len(body))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }
	}
	return c.client.Do(ctx, req)
}

// drain reads a little of the body, so the connection can be reused, and
// closes it.
func drain(resp *http.Response) {
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	_ = resp.Body.Close()
}

// begin prepares one operation. The returned context ends when ctx ends or
// the file system is closed; a nil ctx means no cancellation of its own. It
// fails without doing work when the file system is closed or ctx is done.
func (c *core) begin(ctx context.Context, op, name string) (context.Context, context.CancelFunc, error) {
	if c.closed.Load() {
		return nil, nil, &gofs.PathError{Op: op, Path: name, Err: gofs.ErrClosed}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, &gofs.PathError{Op: op, Path: name, Err: err}
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	return ctx, func() { stop(); cancel() }, nil
}

func (c *core) shutdown() {
	c.once.Do(func() {
		c.closed.Store(true)
		c.cancel()
		c.client.CloseIdleConnections()
		c.state.Close()
	})
}

// Type returns "webdav".
func (f *FS) Type() string { return "webdav" }

// Close releases idle connections, cancels requests in flight and reports
// [fs.StateClosed] to the function of [fs.WithStateFunc], once. Later calls
// on the FS, its views and its open files fail with [io/fs.ErrClosed]. It is
// safe to call more than once. Closing a view made by [FS.Sub] does nothing.
func (f *FS) Close() error {
	if !f.sub {
		f.c.shutdown()
	}
	return nil
}

// Ping sends one OPTIONS request for the collection of this view and
// discards the answer. OPTIONS is what [Dial] probes with, it carries no
// body, and a server answers it without touching its storage, which makes
// it the cheapest request that shows the server is there. It goes through
// the same path as any other request, so credentials, redirects and
// certificate trust apply. Any HTTP status, a 405 or 501 included, shows
// the server answers and gives a nil error; a 401 that the credentials
// provider could not resolve is an error that matches [fs.ErrAuth]. The
// whole call takes no longer than [Options.ResponseHeaderTimeout] (default
// 30s) or ctx, whichever ends first; a nil ctx means no cancellation beyond
// the timeout. On a closed FS the error matches [fs.ErrClosed]. Other
// errors are a [*fs.PathError] with operation "ping" and path ".". The
// outcome updates the state reported to [fs.WithStateFunc].
func (f *FS) Ping(ctx context.Context) error {
	ctx, cancel, err := f.c.begin(ctx, "ping", ".")
	if err != nil {
		return err
	}
	defer cancel()
	if err := f.c.client.Ping(ctx, http.MethodOptions, f.urlFor(".", true), f.c.opts.ResponseHeaderTimeout); err != nil {
		return &fs.PathError{Op: "ping", Path: ".", Err: err}
	}
	return nil
}

// urlFor returns the request URL for name, which must satisfy
// [io/fs.ValidPath]. Each segment is percent-encoded once. A collection URL
// ends in "/".
func (f *FS) urlFor(name string, collection bool) *url.URL {
	u := *f.c.base
	rel := name
	switch {
	case f.prefix != "" && name == ".":
		rel = f.prefix
	case f.prefix != "":
		rel = f.prefix + "/" + name
	}
	if rel == "." {
		rel = ""
	}
	u.Path = f.c.base.Path + rel
	if collection && rel != "" {
		u.Path += "/"
	}
	u.RawPath = ""
	return &u
}

// check validates name for op.
func check(op, name string) error {
	if !gofs.ValidPath(name) {
		return &gofs.PathError{Op: op, Path: name, Err: gofs.ErrInvalid}
	}
	return nil
}

// join returns the path of name inside the view, for messages.
func (f *FS) join(name string) string { return path.Join(f.prefix, name) }
