package upnp

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultRoot            = "0"
	DefaultPageSize        = 200
	DefaultMaxResponseSize = 8 << 20
	DefaultMaxDIDLSize     = 4 << 20
	DefaultMaxChildren     = defaults.MaxEntries
	DefaultMaxListingSize  = 64 << 20 // about 500 bytes of estimated memory for each of the default 100000 children, plus headroom
	DefaultMaxDepth        = 64
	DefaultMaxConns        = 4
	DefaultMaxOpenFiles    = defaults.MaxOpenFiles
	DefaultDialTimeout     = 5 * time.Second  // shorter than defaults.DialTimeout: media servers are on the LAN
	DefaultCallTimeout     = 15 * time.Second // shorter than defaults.CallTimeout: SOAP calls are small
	DefaultStallTimeout    = defaults.StallTimeout
	DefaultListingTTL      = 30 * time.Second
	DefaultListTimeout     = 5 * time.Minute // a listing is many calls; this ends a server that never stops paging
	DefaultMaxReadFile     = defaults.MaxReadFile
	DefaultWatchInterval   = 30 * time.Second // one small SOAP call per poll, on a LAN device that may be weak
	DefaultUserAgent       = defaults.UserAgent + " UPnP/1.1"
)

// Upper bounds of the options that have one.
const (
	maxPageSize        = 5000
	maxMaxResponseSize = 64 << 20
	maxMaxListingSize  = 1 << 30
	maxMaxConns        = 64
	maxMaxOpenFiles    = 1 << 16
)

// minWatchInterval is the smallest accepted WatchInterval.
const minWatchInterval = time.Second

// Options configures [Dial]. The zero value selects the defaults. Fields with
// a url tag can also be set from the query string of a upnp:// URL passed to
// fs.Open; the others only from Go code.
type Options struct {
	// Desc is the path of the device description on the host, for example
	// "/rootDesc.xml". Empty tries a short list of common paths. Ignored
	// when [Dial] is given an http:// description URL. Query parameter: desc.
	Desc string `url:"desc"`

	// Root is the object ID mounted as the file system root. Default "0",
	// the root container of every ContentDirectory. A container path in a
	// upnp:// URL is resolved below Root. Query parameter: root.
	Root string `url:"root"`

	// PageSize is the RequestedCount of each Browse call, from 1 to 5000.
	// The server may return fewer. Default 200. Query parameter: page.
	PageSize int `url:"page"`

	// MaxResponseSize bounds one SOAP response body in bytes, at most
	// 64 MiB. Default 8 MiB. Query parameter: maxresp.
	MaxResponseSize int64 `url:"maxresp"`

	// MaxDIDLSize bounds the DIDL-Lite document inside one Browse response,
	// in bytes, at most MaxResponseSize. Default 4 MiB. Query parameter:
	// maxdidl.
	MaxDIDLSize int64 `url:"maxdidl"`

	// MaxChildren bounds the entries of one container. A larger container
	// fails to list with an error matching [ErrLimit]. Default 100000.
	// Query parameter: maxchildren.
	MaxChildren int `url:"maxchildren"`

	// MaxListingSize bounds the estimated memory one container listing may
	// need, in bytes, at most 1 GiB. The estimate counts the text of every
	// property plus a fixed overhead of about 300 bytes per object and per
	// resource and extra property, and the names and URLs built from them
	// (a URL with non-ASCII characters grows when escaped), because a hostile server can make a tiny
	// document cost many times its length. MaxChildren bounds the count of
	// entries; this bounds their weight, so a server cannot send fat
	// objects for ever. A listing over it fails with an error matching
	// [ErrLimit]. It may be smaller than MaxDIDLSize. The listing cache
	// holds at most twice this much. Default 64 MiB, room for roughly
	// 100000 typical music items. Query parameter: maxlisting.
	MaxListingSize int64 `url:"maxlisting"`

	// MaxDepth bounds the number of components of a path. Default 64.
	// Query parameter: maxdepth.
	MaxDepth int `url:"maxdepth"`

	// MaxConns bounds concurrent HTTP requests to the device, from 1 to
	// 64. Many embedded servers handle only a few at once. Default 4. Query
	// parameter: conns.
	MaxConns int `url:"conns"`

	// MaxOpenFiles bounds the files open at once: regular files from Open
	// and album art from OpenAlbumArt, from 1 to 65536. Open waits for a
	// free slot until its context ends; Close of the file frees the slot.
	// A directory holds none. An open file holds no connection between
	// reads, so this is not MaxConns. Default 64. Query parameter: maxopen.
	MaxOpenFiles int `url:"maxopen"`

	// DialTimeout bounds connecting. Default 5s. Query parameter:
	// dialtimeout.
	DialTimeout time.Duration `url:"dialtimeout"`

	// CallTimeout bounds each SOAP call and each wait for response headers.
	// Default 15s. Query parameter: timeout.
	CallTimeout time.Duration `url:"timeout"`

	// StallTimeout fails a media body read that delivers fewer than 64 KiB
	// in this much read time. Default 30s. Query parameter: stalltimeout.
	StallTimeout time.Duration `url:"stalltimeout"`

	// ListTimeout bounds the time one container listing may take, all its
	// Browse pages together. CallTimeout bounds each page; this bounds a
	// server that answers every page in time but never ends the list. A
	// listing that runs over fails with an error matching
	// [context.DeadlineExceeded]. Default 5m. Query parameter: listtimeout.
	ListTimeout time.Duration `url:"listtimeout"`

	// ListingTTL is how long a container listing is reused without asking
	// the server. After it, the listing is still reused if the server's
	// SystemUpdateID has not changed (one small SOAP call). Negative
	// disables the cache: every lookup lists again. Default 30s. Query
	// parameter: listingttl.
	ListingTTL time.Duration `url:"listingttl"`

	// MaxReadFile caps the size ReadFile accepts, in bytes. Default
	// 256 MiB. Query parameter: maxreadfile.
	MaxReadFile int64 `url:"maxreadfile"`

	// WatchInterval is the time between the SystemUpdateID polls of
	// [FS.Watch], from 1s. Default 30s. Query parameter: watchinterval.
	WatchInterval time.Duration `url:"watchinterval"`

	// FilterAll sends Browse Filter "*" instead of the list of properties
	// the package uses, for servers that reject long filters. Without it
	// the client still falls back to "*" once if the server rejects the
	// list. Default false. Query parameter: filterall.
	FilterAll bool `url:"filterall"`

	// ServerSort sends SortCriteria "+dc:title" when the server lists
	// dc:title in GetSortCapabilities. Listings are sorted locally either
	// way; this only changes the order the server pages in. Default false.
	// Query parameter: serversort.
	ServerSort bool `url:"serversort"`

	// AllowCrossHost lets control, resource and album art URLs point at a
	// host other than the description's host. Without it such URLs are
	// refused, so a server cannot make the client fetch from arbitrary
	// hosts. Any port of the same host is always allowed. Default false.
	// Query parameter: crosshost.
	AllowCrossHost bool `url:"crosshost"`

	// UserAgent is the User-Agent header. Default
	// "github.com/BeatGlow/fs UPnP/1.1". Query parameter: useragent.
	UserAgent string `url:"useragent"`

	// Transport replaces the HTTP transport built from the timeouts and
	// MaxConns. Default none. Not settable from a URL.
	Transport http.RoundTripper

	// log is built from fs.WithLogger; the nil Logger logs nothing.
	log logx.Logger

	// state reports connection state changes to the function of
	// fs.WithStateFunc; nil when there is none.
	state *statex.Reporter
}

// Option sets one or more fields of [Options]. Pass options to [Dial] or to
// fs.Open; as an fs.OpenOption an Option applies only to the kind "upnp".
// Options apply in the order given, after the URL query. The logger is not
// an option of this package: pass fs.WithLogger.
type Option func(*Options)

// ApplyOpen implements fs.OpenOption.
func (o Option) ApplyOpen(c *fs.OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, "upnp")
}

// WithDesc sets Options.Desc (URL parameter desc).
func WithDesc(path string) Option { return func(o *Options) { o.Desc = path } }

// WithRoot sets Options.Root (URL parameter root).
func WithRoot(objectID string) Option { return func(o *Options) { o.Root = objectID } }

// WithPageSize sets Options.PageSize (URL parameter page).
func WithPageSize(n int) Option { return func(o *Options) { o.PageSize = n } }

// WithLimits sets MaxResponseSize, MaxDIDLSize, MaxChildren and MaxDepth
// (URL parameters maxresp, maxdidl, maxchildren and maxdepth). A zero
// argument leaves that field unchanged.
func WithLimits(maxResponse, maxDIDL int64, maxChildren, maxDepth int) Option {
	return func(o *Options) {
		if maxResponse != 0 {
			o.MaxResponseSize = maxResponse
		}
		if maxDIDL != 0 {
			o.MaxDIDLSize = maxDIDL
		}
		if maxChildren != 0 {
			o.MaxChildren = maxChildren
		}
		if maxDepth != 0 {
			o.MaxDepth = maxDepth
		}
	}
}

// WithMaxListingSize sets Options.MaxListingSize (URL parameter maxlisting).
func WithMaxListingSize(n int64) Option { return func(o *Options) { o.MaxListingSize = n } }

// WithMaxConns sets Options.MaxConns (URL parameter conns).
func WithMaxConns(n int) Option { return func(o *Options) { o.MaxConns = n } }

// WithMaxOpenFiles sets Options.MaxOpenFiles, the files open at once. Zero
// leaves the field as it was. URL parameter: maxopen.
func WithMaxOpenFiles(n int) Option {
	return func(o *Options) {
		if n != 0 {
			o.MaxOpenFiles = n
		}
	}
}

// WithTimeouts sets DialTimeout, CallTimeout and StallTimeout (URL
// parameters dialtimeout, timeout and stalltimeout). A zero argument leaves
// that field unchanged.
func WithTimeouts(dial, call, stall time.Duration) Option {
	return func(o *Options) {
		if dial != 0 {
			o.DialTimeout = dial
		}
		if call != 0 {
			o.CallTimeout = call
		}
		if stall != 0 {
			o.StallTimeout = stall
		}
	}
}

// WithListTimeout sets Options.ListTimeout (URL parameter listtimeout).
func WithListTimeout(d time.Duration) Option { return func(o *Options) { o.ListTimeout = d } }

// WithListingTTL sets Options.ListingTTL (URL parameter listingttl).
func WithListingTTL(d time.Duration) Option { return func(o *Options) { o.ListingTTL = d } }

// WithMaxReadFile sets Options.MaxReadFile (URL parameter maxreadfile).
func WithMaxReadFile(n int64) Option { return func(o *Options) { o.MaxReadFile = n } }

// WithWatchInterval sets Options.WatchInterval (URL parameter
// watchinterval).
func WithWatchInterval(d time.Duration) Option { return func(o *Options) { o.WatchInterval = d } }

// WithFilterAll sets Options.FilterAll to true (URL parameter filterall).
func WithFilterAll() Option { return func(o *Options) { o.FilterAll = true } }

// WithServerSort sets Options.ServerSort to true (URL parameter serversort).
func WithServerSort() Option { return func(o *Options) { o.ServerSort = true } }

// WithCrossHost sets Options.AllowCrossHost to true (URL parameter
// crosshost).
func WithCrossHost() Option { return func(o *Options) { o.AllowCrossHost = true } }

// WithUserAgent sets Options.UserAgent (URL parameter useragent).
func WithUserAgent(s string) Option { return func(o *Options) { o.UserAgent = s } }

// WithTransport sets Options.Transport. It has no URL parameter.
func WithTransport(t http.RoundTripper) Option { return func(o *Options) { o.Transport = t } }

// resolved returns a copy of o with every default applied and every value
// checked. It is the only place where defaults are chosen.
func (o *Options) resolved() (Options, error) {
	r := *o
	if r.Root == "" {
		r.Root = DefaultRoot
	}
	for _, d := range []struct {
		name string
		v    *time.Duration
		def  time.Duration
	}{
		{"DialTimeout", &r.DialTimeout, DefaultDialTimeout},
		{"CallTimeout", &r.CallTimeout, DefaultCallTimeout},
		{"StallTimeout", &r.StallTimeout, DefaultStallTimeout},
		{"ListTimeout", &r.ListTimeout, DefaultListTimeout},
	} {
		if *d.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, d.name)
		}
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	if r.ListingTTL == 0 {
		r.ListingTTL = DefaultListingTTL
	}
	if r.WatchInterval == 0 {
		r.WatchInterval = DefaultWatchInterval
	}
	if r.WatchInterval < minWatchInterval {
		return r, fmt.Errorf("%w: WatchInterval %v is below %v", errInvalidOption, r.WatchInterval, minWatchInterval)
	}
	for _, n := range []struct {
		name     string
		v        *int
		def, max int
	}{
		{"PageSize", &r.PageSize, DefaultPageSize, maxPageSize},
		{"MaxChildren", &r.MaxChildren, DefaultMaxChildren, 0},
		{"MaxDepth", &r.MaxDepth, DefaultMaxDepth, 0},
		{"MaxConns", &r.MaxConns, DefaultMaxConns, maxMaxConns},
		{"MaxOpenFiles", &r.MaxOpenFiles, DefaultMaxOpenFiles, maxMaxOpenFiles},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, n.name)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
		if n.max > 0 && *n.v > n.max {
			return r, fmt.Errorf("%w: %s %d exceeds %d", errInvalidOption, n.name, *n.v, n.max)
		}
	}
	for _, n := range []struct {
		name     string
		v        *int64
		def, max int64
	}{
		{"MaxResponseSize", &r.MaxResponseSize, DefaultMaxResponseSize, maxMaxResponseSize},
		{"MaxDIDLSize", &r.MaxDIDLSize, DefaultMaxDIDLSize, 0},
		{"MaxListingSize", &r.MaxListingSize, DefaultMaxListingSize, maxMaxListingSize},
		{"MaxReadFile", &r.MaxReadFile, DefaultMaxReadFile, 0},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, n.name)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
		if n.max > 0 && *n.v > n.max {
			return r, fmt.Errorf("%w: %s %d exceeds %d", errInvalidOption, n.name, *n.v, n.max)
		}
	}
	if r.MaxDIDLSize > r.MaxResponseSize {
		r.MaxDIDLSize = r.MaxResponseSize
	}
	if r.UserAgent == "" {
		r.UserAgent = DefaultUserAgent
	}
	return r, nil
}

// httpConfig returns the httpx configuration for resolved options o.
func (o *Options) httpConfig() httpx.Config {
	return httpx.Config{
		// Media servers are on the LAN; an environment proxy would only
		// get in the way.
		Proxy:                 func(*http.Request) (*url.URL, error) { return nil, nil },
		Transport:             o.Transport,
		DialTimeout:           o.DialTimeout,
		ResponseHeaderTimeout: o.CallTimeout,
		StallTimeout:          o.StallTimeout,
		RetryTimeout:          o.CallTimeout,
		MaxConnsPerHost:       o.MaxConns,
		MaxInFlight:           o.MaxConns,
		MaxRedirects:          3,
		AllowCrossOrigin:      o.AllowCrossHost,
		// Redirects follow the host policy, so a refused one matches
		// ErrHostPolicy. Every hop followed is on the description's host,
		// so the URL being redirected stands in for the description's.
		CheckRedirect: func(from, to *url.URL) error { return hostPolicy(o.AllowCrossHost, from, to) },
		UserAgent:     o.UserAgent,
		Logger:        o.log,
	}
}

// errInvalidOption wraps option errors so [errors.Is](err, [io/fs.ErrInvalid])
// holds.
var errInvalidOption = fmt.Errorf("upnp: invalid option: %w", fs.ErrInvalid)
