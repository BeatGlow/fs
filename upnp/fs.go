package upnp

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/upnp/internal/cds"
	"github.com/BeatGlow/fs/upnp/internal/desc"
	"github.com/BeatGlow/fs/upnp/internal/didl"
	"github.com/BeatGlow/fs/upnp/internal/soap"
)

// descPaths are tried in order when Options.Desc is empty.
var descPaths = []string{"/rootDesc.xml", "/description.xml", "/DeviceDescription.xml", "/upnp/description.xml"}

// maxDescription bounds a device description in bytes.
const maxDescription = 256 << 10

// core is the state shared by an FS and its views.
type core struct {
	client *httpx.Client
	cds    *cds.Client
	opts   Options
	log    logx.Logger
	desc   *url.URL // where the description came from
	dev    *desc.Device
	sort   string

	filterAll atomic.Bool // Filter "*": by option, or after the server rejected the list

	ctx    context.Context // ends when the FS is closed
	cancel context.CancelFunc
	once   sync.Once
	closed atomic.Bool

	cache *listingCache
	slots *httpx.Slots // MaxOpenFiles
	state *statex.Reporter
}

// FS is a read-only view of a UPnP ContentDirectory. It is safe for
// concurrent use. Create one with [Dial] or with fs.Open and a upnp:// URL.
//
// Containers are directories and items are files. Names come from dc:title,
// cleaned and made unique within their container (see the package
// documentation). A path component "~id=<object ID, URL-escaped>" names an
// object by ID instead, without listing its parent.
type FS struct {
	c      *core
	rootID string
	sub    bool // a view made by Sub; closing it does nothing
}

var (
	_ fs.FS          = (*FS)(nil)
	_ fs.StatFS      = (*FS)(nil)
	_ fs.ReadDirFS   = (*FS)(nil)
	_ fs.ReadFileFS  = (*FS)(nil)
	_ fs.SubFS       = (*FS)(nil)
	_ fs.TypedStatFS = (*FS)(nil)
	_ fs.Pinger      = (*FS)(nil)
)

// Dial connects to a MediaServer and returns its content directory as a
// file system. rawURL is either a upnp:// URL as fs.Open takes it,
//
//	upnp://host:port/Music/Albums?desc=/rootDesc.xml
//
// whose path is a container path below Options.Root, or the http:// URL of
// the device description itself. Dial fetches the description and checks
// that the device has a ContentDirectory service; ctx bounds only that.
//
// opts mix this package's [Option] values with fs.WithLogger. They apply
// after the URL's query parameters, in the order given.
func Dial(ctx context.Context, rawURL string, opts ...fs.OpenOption) (*FS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("upnp: bad URL: %w", errors.Unwrap(err))
	}
	cfg, err := fs.NewOpenConfig("upnp", opts...)
	if err != nil {
		return nil, err
	}
	return open(ctx, u, cfg)
}

// dial is [Dial] with the options collected.
func dial(ctx context.Context, u *url.URL, opts Options) (*FS, error) {
	o, err := opts.resolved()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if u.Hostname() == "" {
		return nil, errors.New("upnp: URL has no host")
	}
	var (
		candidates []*url.URL
		container  string
	)
	switch strings.ToLower(u.Scheme) {
	case "upnp":
		if u.Port() == "" && looksLikeUDN(u.Hostname()) {
			return nil, fmt.Errorf("upnp: %q is a device UDN; find the server with package discover, or give host:port: %w", u.Hostname(), errors.ErrUnsupported)
		}
		paths := descPaths
		if o.Desc != "" {
			paths = []string{o.Desc}
		}
		for _, p := range paths {
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			// Build the URL, not parse a string: a zoned IPv6 host such as
			// [fe80::1%eth0] does not parse unless the zone is escaped.
			du := &url.URL{Scheme: "http", Host: u.Host}
			if err := setPath(du, p); err != nil {
				return nil, fmt.Errorf("upnp: bad desc %q: %w", p, fs.ErrInvalid)
			}
			candidates = append(candidates, du)
		}
		container = strings.Trim(u.Path, "/")
	case "http", "https":
		du := *u
		du.RawQuery, du.Fragment, du.User = "", "", nil
		candidates = []*url.URL{&du}
	default:
		return nil, fmt.Errorf("upnp: unsupported URL scheme %q", u.Scheme)
	}
	if container != "" && !gofs.ValidPath(container) {
		return nil, fmt.Errorf("upnp: bad container path %q: %w", container, fs.ErrInvalid)
	}
	// The file system reports connecting, then connected, or the state the
	// failure implies followed by closed.
	o.state.Set(fs.StateConnecting, nil)
	client, err := httpx.New(o.httpConfig())
	if err != nil {
		o.state.Set(fs.StateUnreachable, err)
		o.state.Close()
		return nil, fmt.Errorf("upnp: %w", err)
	}
	c := &core{client: client, opts: o, log: o.log, cache: newListingCache(o.MaxChildren, o.MaxListingSize), slots: httpx.NewSlots(o.MaxOpenFiles), state: o.state}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.filterAll.Store(o.FilterAll)
	if o.AllowCrossHost {
		c.log.Warn(ctx, "cross-host URLs from the server are allowed", slog.String(logx.KeyURL, logx.URL(u)))
	}
	if err := c.connect(ctx, candidates); err != nil {
		c.failOpen(err)
		return nil, err
	}
	f := &FS{c: c, rootID: o.Root}
	if container != "" {
		info, err := f.resolve(ctx, container)
		if err != nil {
			c.failOpen(err)
			return nil, fmt.Errorf("upnp: container %q: %w", container, wrapErr(err))
		}
		if !info.IsDir() {
			c.failOpen(fs.ErrInvalid)
			return nil, fmt.Errorf("upnp: %q is not a container: %w", container, fs.ErrInvalid)
		}
		f.rootID = info.obj.ID
	}
	// Only now do later requests report their own outcome, so the requests
	// of the open are judged by the open as a whole.
	client.SetState(o.state)
	o.state.Set(fs.StateConnected, nil)
	return f, nil
}

// failOpen reports the state that the failed open with err leaves behind,
// then closes the half-built core, which reports closed.
func (c *core) failOpen(err error) {
	c.state.Set(httpx.FailState(err), err)
	c.shutdown()
}

// setPath sets the path and query of u from p, as "/path?query" in a URL.
func setPath(u *url.URL, p string) error {
	pu, err := url.Parse("http://x" + p)
	if err != nil {
		return err
	}
	u.Path, u.RawPath, u.RawQuery = pu.Path, pu.RawPath, pu.RawQuery
	return nil
}

// looksLikeUDN reports whether a URL host is a UUID, as a UDN without its
// "uuid:" prefix is.
func looksLikeUDN(h string) bool {
	if len(h) != 36 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}

// controlRefusedError is the error of a description whose ContentDirectory
// control URLs the host policy refused. It matches [ErrHostPolicy].
type controlRefusedError struct {
	host  string // the device the description came from
	cause error  // an error matching ErrHostPolicy
}

func (e *controlRefusedError) Error() string {
	msg := fmt.Sprintf("upnp: the ContentDirectory control URL of %s is refused: %s", e.host, strings.TrimPrefix(e.cause.Error(), ErrHostPolicy.Error()+": "))
	var other *otherHostError
	if errors.As(e.cause, &other) {
		msg += " (WithCrossHost, or crosshost=1 in the URL, allows other hosts)"
	}
	return msg
}

func (e *controlRefusedError) Unwrap() error { return e.cause }

// otherHostError is the part of a host policy error that says a URL is on
// another host, the one an AllowCrossHost option would lift.
type otherHostError struct{ host string }

func (e *otherHostError) Error() string { return fmt.Sprintf("host %q is not the device host", e.host) }

// connect fetches the first description that parses and has a usable
// ContentDirectory, and sets up the cds client. A service whose control URL
// the host policy refuses is skipped in favour of the next one.
func (c *core) connect(ctx context.Context, candidates []*url.URL) error {
	var (
		lastErr error // the last error that was not "not found"
		refused error // the first host policy refusal of a control URL
	)
	for _, du := range candidates {
		dev, err := c.fetchDescription(ctx, du)
		if err == nil {
			err = desc.ErrNoContentDirectory
			for _, svc := range dev.ContentDirectories() {
				perr := c.allowedFor(du, svc.Control)
				if perr != nil {
					if refused == nil {
						refused = &controlRefusedError{host: du.Host, cause: perr}
					}
					continue
				}
				c.desc, c.dev = du, dev
				c.cds = &cds.Client{
					HTTP:        c.client,
					Control:     svc.Control,
					ServiceType: svc.Type,
					MaxResponse: c.opts.MaxResponseSize,
					MaxDIDL:     int(c.opts.MaxDIDLSize),
					Timeout:     c.opts.CallTimeout,
				}
				err = nil
				break
			}
			if err == nil {
				break
			}
		}
		if ctx.Err() != nil {
			return fmt.Errorf("upnp: %w", ctx.Err())
		}
		if lastErr == nil || !errors.Is(err, gofs.ErrNotExist) {
			lastErr = err
		}
	}
	if c.cds == nil {
		if refused != nil {
			return refused
		}
		return fmt.Errorf("upnp: no usable device description on %s: %w", candidates[0].Host, wrapErr(lastErr))
	}
	if c.opts.ServerSort {
		caps, err := c.cds.SortCapabilities(ctx)
		switch {
		case err != nil:
			c.log.Debug(ctx, "GetSortCapabilities failed; sorting locally only", slog.Any(logx.KeyErr, err))
		case slices.Contains(caps, "dc:title") || slices.Contains(caps, "*"):
			c.sort = "+dc:title"
		}
	}
	return nil
}

func (c *core) fetchDescription(ctx context.Context, u *url.URL) (*desc.Device, error) {
	ctx, cancel := context.WithTimeout(ctx, c.opts.CallTimeout)
	defer cancel()
	resp, err := c.client.Do(ctx, &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: http.Header{}})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, httpx.StatusError(resp)
	}
	return desc.Parse(httpx.LimitBody(resp.Body, maxDescription), u)
}

// allowed applies the host policy to a URL the server supplied.
func (c *core) allowed(u *url.URL) error { return c.allowedFor(c.desc, u) }

// allowedFor applies the host policy to u, a URL the server supplied, with
// base the URL the description came from. A nil base allows nothing unless
// Options.AllowCrossHost is set.
func (c *core) allowedFor(base, u *url.URL) error {
	return hostPolicy(c.opts.AllowCrossHost, base, u)
}

// hostPolicy is the host policy: u must use http or https, carry no
// userinfo, and name the host of base (any port) unless allowCross is set.
func hostPolicy(allowCross bool, base, u *url.URL) error {
	if u == nil {
		return ErrHostPolicy
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: scheme %q", ErrHostPolicy, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: URL has userinfo", ErrHostPolicy)
	}
	if allowCross {
		return nil
	}
	if base == nil || u.Hostname() == "" || !strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(base.Hostname(), ".")) {
		return fmt.Errorf("%w: %w", ErrHostPolicy, &otherHostError{host: u.Hostname()})
	}
	return nil
}

// resolveRef resolves a URL from DIDL-Lite against the description URL and
// applies the host policy.
func (c *core) resolveRef(ref string) (*url.URL, error) {
	u, err := url.Parse(ref)
	if err != nil {
		return nil, fmt.Errorf("%w: bad URL", ErrHostPolicy)
	}
	u = c.desc.ResolveReference(u)
	return u, c.allowed(u)
}

// begin prepares one operation. The returned context ends when ctx ends or
// the file system is closed.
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

// Type returns "upnp".
func (f *FS) Type() string { return "upnp" }

// Close cancels requests in flight, releases idle connections and reports
// [fs.StateClosed] to the function of [fs.WithStateFunc], once. Later calls
// on the FS, its views and its files fail with [io/fs.ErrClosed]. Closing a
// view made by [FS.Sub] does nothing.
func (f *FS) Close() error {
	if !f.sub {
		f.c.shutdown()
	}
	return nil
}

// Ping fetches the device description with one GET and discards the body.
// Every UPnP device has to serve its description, it is small, and it needs
// no SOAP call or content directory query, so it shows that the HTTP server
// answers at the cost of a single round trip. HEAD would be cheaper but
// embedded servers handle it less reliably. The request goes through the
// same path as any other, so redirects and the host policy apply. Any HTTP
// status shows the server answers and gives a nil error; a 401 is an error
// that matches [fs.ErrAuth]. The whole call takes no longer than
// [Options.CallTimeout] (default 15s) or ctx, whichever ends first; a nil
// ctx means no cancellation beyond the timeout. On a closed FS the error
// matches [fs.ErrClosed]. Other errors are a [*fs.PathError] with operation
// "ping" and path ".". The outcome updates the state reported to
// [fs.WithStateFunc].
func (f *FS) Ping(ctx context.Context) error {
	ctx, cancel, err := f.c.begin(ctx, "ping", ".")
	if err != nil {
		return err
	}
	defer cancel()
	if err := f.c.client.Ping(ctx, http.MethodGet, f.c.desc, f.c.opts.CallTimeout); err != nil {
		return &fs.PathError{Op: "ping", Path: ".", Err: err}
	}
	return nil
}

// UDN returns the unique device name of the server, "uuid:...".
func (f *FS) UDN() string { return f.c.dev.UDN }

// FriendlyName returns the server's name for people.
func (f *FS) FriendlyName() string { return f.c.dev.FriendlyName }

// SystemUpdateID calls GetSystemUpdateID. The value changes whenever
// something in the content directory changes, so an indexer can poll it and
// skip a rescan while it stays the same. Some servers bump it for changes
// that do not affect what they list.
func (f *FS) SystemUpdateID(ctx context.Context) (uint32, error) {
	ctx, done, err := f.c.begin(ctx, "systemupdateid", ".")
	if err != nil {
		return 0, err
	}
	defer done()
	id, err := f.c.cds.SystemUpdateID(ctx)
	if err != nil {
		return 0, f.c.pathError("systemupdateid", ".", err)
	}
	return id, nil
}

// rootInfo describes the root of the view.
func (f *FS) rootInfo() *fileInfo {
	return &fileInfo{name: ".", obj: &didl.Object{ID: f.rootID, Container: true, ChildCount: -1}, udn: f.c.dev.UDN, res: -1, size: -1}
}

// resolve finds the object at name, a valid path.
func (f *FS) resolve(ctx context.Context, name string) (*fileInfo, error) {
	cur := f.rootInfo()
	if name == "." {
		return cur, nil
	}
	parts := strings.Split(name, "/")
	if len(parts) > f.c.opts.MaxDepth {
		return nil, fmt.Errorf("%w: path has more than %d components", ErrLimit, f.c.opts.MaxDepth)
	}
	for _, p := range parts {
		if strings.HasPrefix(p, idPrefix) {
			id, err := url.PathUnescape(p[len(idPrefix):])
			if err != nil || id == "" {
				return nil, fmt.Errorf("%w: bad object ID component %q", gofs.ErrInvalid, p)
			}
			cur, err = f.c.metadata(ctx, id)
			if err != nil {
				return nil, err
			}
			continue
		}
		if !cur.IsDir() {
			return nil, gofs.ErrNotExist
		}
		l, err := f.c.list(ctx, cur.obj.ID)
		if err != nil {
			return nil, err
		}
		next, ok := l.byName[p]
		if !ok {
			return nil, gofs.ErrNotExist
		}
		cur = next
	}
	return cur, nil
}

// metadata fetches one object by ID.
func (c *core) metadata(ctx context.Context, id string) (*fileInfo, error) {
	var o *didl.Object
	err := c.withFilter(ctx, func(ctx context.Context, filter string) error {
		var err error
		o, err = c.cds.Metadata(ctx, id, filter)
		return err
	})
	if err != nil {
		return nil, err
	}
	fi := c.newInfo(o)
	fi.name = joinName(fi.base, "", fi.ext)
	return fi, nil
}

// withFilter runs call with the Browse filter. If the server rejects the
// property list with a fault that suggests it, the call is retried once with
// "*", which is then used for the life of the FS.
func (c *core) withFilter(ctx context.Context, call func(ctx context.Context, filter string) error) error {
	filter := cds.Filter
	if c.filterAll.Load() {
		filter = "*"
	}
	err := call(ctx, filter)
	var fault *soap.Fault
	if err == nil || filter == "*" || !errors.As(err, &fault) {
		return err
	}
	switch fault.Code {
	case cds.CodeInvalidArgs, cds.CodeArgumentInvalid, cds.CodeArgumentOutOfRange, cds.CodeActionFailed, cds.CodeCannotProcess:
	default:
		return err
	}
	c.log.Debug(ctx, "server rejected the Browse filter; using \"*\"", slog.Any(logx.KeyErr, err))
	if err2 := call(ctx, "*"); err2 != nil {
		return err
	}
	c.filterAll.Store(true)
	return nil
}

// newInfo builds the fileInfo of an object, without the unique name.
func (c *core) newInfo(o *didl.Object) *fileInfo {
	fi := &fileInfo{obj: o, udn: c.dev.UDN, res: -1, size: -1, mod: parseDate(o.Date)}
	if !o.Container {
		fi.res = cds.PickRes(o)
		if fi.res < 0 {
			fi.resErr = ErrNoResource
		} else {
			r := &o.Res[fi.res]
			fi.size = r.Size
			if pi, err := didl.ParseProtocolInfo(r.ProtocolInfo); err == nil {
				fi.mime = strings.Clone(pi.MIME()) // not a slice of ProtocolInfo
			}
			fi.resURL, fi.resErr = c.resolveRef(r.URL)
			if fi.resErr != nil {
				fi.resURL = nil
			}
		}
	}
	if o.AlbumArtURI != "" {
		if u, err := c.resolveRef(o.AlbumArtURI); err == nil {
			fi.art = u.String()
		}
	}
	fi.base, fi.ext = nameParts(o, fi.resURL, fi.mime)
	// Keep only the chosen resource: a listing holds every object, and a
	// server can give each of them dozens of resources. The decoded object
	// may be shared, so trim a copy.
	trimmed := *o
	trimmed.Res = nil
	if fi.res >= 0 {
		trimmed.Res = []didl.Res{o.Res[fi.res]}
		fi.res = 0
	}
	fi.obj = &trimmed
	return fi
}

// probeSize asks the server for the length of an item's resource: HEAD, or
// a one-byte ranged GET for servers that reject HEAD. It returns -1 when
// neither tells.
func (c *core) probeSize(ctx context.Context, u *url.URL) int64 {
	ctx, cancel := context.WithTimeout(ctx, c.opts.CallTimeout)
	defer cancel()
	hdr := http.Header{"Accept-Encoding": {"identity"}}
	resp, err := c.client.Do(ctx, &http.Request{Method: http.MethodHead, URL: u, Host: u.Host, Header: hdr})
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && resp.ContentLength >= 0 {
			return resp.ContentLength
		}
	}
	hdr = http.Header{"Accept-Encoding": {"identity"}, "Range": {"bytes=0-0"}}
	resp, err = c.client.Do(ctx, &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: hdr})
	if err != nil {
		return -1
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusPartialContent:
		if _, _, total, err := httpx.ParseContentRange(resp.Header.Get("Content-Range")); err == nil && total >= 0 {
			return total
		}
	case http.StatusOK:
		return resp.ContentLength
	}
	return -1
}

// statItem returns info, with the size filled in by a probe when the
// listing had none.
func (c *core) statItem(ctx context.Context, info *fileInfo) *fileInfo {
	if info.IsDir() || info.size >= 0 || info.resURL == nil {
		return info
	}
	return info.withSize(c.probeSize(ctx, info.resURL))
}

// drain reads a little of a body so the connection can be reused, and
// closes it.
func drain(b io.ReadCloser) {
	_, _ = io.CopyN(io.Discard, b, 4096)
	_ = b.Close()
}

// Constants of [fileInfo.retained], in bytes on a 64-bit platform.
// TestEntryChargeTracksHeap checks them against the heap.
const (
	// entryOverhead is the fileInfo struct (176 bytes in its size class), its
	// slot in the entries slice and in the name map, and allocator slack.
	entryOverhead = 350

	// urlOverhead is a url.URL struct, 144 bytes.
	urlOverhead = 144

	// resErrOverhead is the error a refused resource URL keeps.
	resErrOverhead = 160
)

// retained estimates the heap the entry keeps, in bytes: its trimmed object,
// the strings and URLs newInfo built from it, and the fixed overhead of the
// entry. A listing is charged the sum of its entries against
// Options.MaxListingSize, and the cache against its budget.
func (fi *fileInfo) retained() int {
	n := fi.obj.Size() + entryOverhead + len(fi.name) + len(fi.base) + len(fi.ext) + len(fi.mime) + len(fi.art)
	if u := fi.resURL; u != nil {
		n += urlOverhead + len(u.Scheme) + len(u.Host) + len(u.Path) + len(u.RawPath) + len(u.RawQuery)
	}
	if fi.resErr != nil && !errors.Is(fi.resErr, ErrNoResource) {
		n += resErrOverhead
	}
	return n
}

// listing is the named children of one container.
type listing struct {
	entries  []*fileInfo // sorted by name
	byName   map[string]*fileInfo
	bytes    int64 // estimated memory it keeps, for the cache budget
	updateID uint32
	hasID    bool
	fetched  time.Time
	used     uint64 // LRU clock
}

// list returns the children of the container id, from the cache when it is
// fresh. Callers asking for the same container at once share one listing.
func (c *core) list(ctx context.Context, id string) (*listing, error) {
	if c.opts.ListingTTL < 0 {
		return c.fetchListing(ctx, id)
	}
	if l, fetched, ok := c.cache.get(id); ok {
		if time.Since(fetched) < c.opts.ListingTTL {
			return l, nil
		}
		if l.hasID {
			sid, err := c.cds.SystemUpdateID(ctx)
			if err == nil && sid == l.updateID {
				c.cache.touch(id, time.Now())
				return l, nil
			}
		}
	}
	return c.cache.do(ctx, c.ctx, id, c.fetchListing)
}

// fetchListing lists a container from the server and names its entries.
func (c *core) fetchListing(ctx context.Context, id string) (*listing, error) {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, c.opts.ListTimeout)
	defer cancel()
	var raw *cds.Listing
	err := c.withFilter(ctx, func(ctx context.Context, filter string) error {
		var err error
		raw, err = c.cds.List(ctx, cds.ListArgs{
			ObjectID:     id,
			Filter:       filter,
			SortCriteria: c.sort,
			PageSize:     c.opts.PageSize,
			MaxChildren:  c.opts.MaxChildren,
			MaxBytes:     c.opts.MaxListingSize,
		})
		return err
	})
	if err != nil {
		if ctx.Err() != nil && parent.Err() == nil {
			// Our deadline, not the caller's or the FS's.
			return nil, fmt.Errorf("upnp: listing container %q took longer than %v (listtimeout): %w", id, c.opts.ListTimeout, context.DeadlineExceeded)
		}
		return nil, err
	}
	l := &listing{byName: make(map[string]*fileInfo, len(raw.Objects)), updateID: raw.UpdateID, hasID: raw.HasUpdateID, fetched: time.Now()}
	seen := make(map[string]bool, len(raw.Objects))
	for _, o := range raw.Objects {
		if o.ID == "" || o.ID == id || seen[o.ID] {
			continue // no ID, the container itself, or a duplicate from paging
		}
		seen[o.ID] = true
		fi := c.newInfo(o)
		l.entries = append(l.entries, fi)
		// The entries are built next to the decoded objects, which are
		// still held, so stop as soon as they alone are over the limit.
		if l.bytes += int64(fi.retained()); l.bytes > c.opts.MaxListingSize {
			return nil, fmt.Errorf("%w: container %q: entries need more than %d bytes of memory", ErrLimit, id, c.opts.MaxListingSize)
		}
	}
	// Names are assigned after the entries are built; charge them too.
	l.bytes = 0
	assignNames(l.entries)
	for _, e := range l.entries {
		l.bytes += int64(e.retained())
	}
	if l.bytes > c.opts.MaxListingSize {
		return nil, fmt.Errorf("%w: container %q: entries need more than %d bytes of memory", ErrLimit, id, c.opts.MaxListingSize)
	}
	slices.SortFunc(l.entries, func(a, b *fileInfo) int { return strings.Compare(a.name, b.name) })
	for _, e := range l.entries {
		l.byName[e.name] = e
	}
	return l, nil
}
