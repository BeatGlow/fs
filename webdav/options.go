package webdav

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultDialTimeout           = defaults.DialTimeout
	DefaultTLSHandshakeTimeout   = defaults.TLSHandshakeTimeout
	DefaultResponseHeaderTimeout = defaults.CallTimeout
	DefaultStallTimeout          = defaults.StallTimeout
	DefaultRetryTimeout          = defaults.RetryTimeout
	DefaultMaxConnsPerHost       = httpx.DefaultMaxConnsPerHost
	DefaultMaxInFlight           = httpx.DefaultMaxInFlight
	DefaultMaxResponseBytes      = 32 << 20
	DefaultMaxEntries            = defaults.MaxEntries
	DefaultMaxXMLDepth           = 32
	DefaultMaxRangeBytes         = httpx.DefaultMaxRangeBytes
	DefaultReadAheadBytes        = httpx.DefaultReadAheadBytes
	DefaultMaxRedirects          = httpx.DefaultMaxRedirects
	DefaultMaxReadFile           = defaults.MaxReadFile
	DefaultMaxOpenFiles          = defaults.MaxOpenFiles
	DefaultUserAgent             = defaults.UserAgent
	DefaultWatchInterval         = 10 * time.Second // a poll is one small REPORT
)

// minWatchInterval is the smallest accepted WatchInterval.
const minWatchInterval = time.Second

// Options configures [Dial]. A nil *Options and the zero value both select
// the defaults. Fields with a url tag can also be set from the query string
// of a webdav:// or webdavs:// URL passed to fs.Open; the others only from
// Go code.
type Options struct {
	// creds supplies the user name and password when the server answers
	// 401 with a Basic or Digest challenge. It comes from
	// fs.WithCredentials. It is called lazily, with Attempt counting from 1
	// for each host and realm, and the result is cached for the life of the
	// FS. The client gives up after fs.ErrNoCredentials or 3 attempts.
	// Default: none; a password in the URL is the static alternative.
	creds fs.CredentialsProvider

	// reqURL is the opened URL without its password, for credentials and
	// trust requests; name is the advertised server name. roots and trust
	// come from fs.WithRootCAs and the trust helpers.
	reqURL *url.URL
	name   string
	roots  *x509.CertPool

	// addr is the address from fs.WithAddress, or invalid.
	addr  netip.Addr
	trust *httpx.Trust

	// BearerToken returns the token for "Authorization: Bearer". It is
	// called again after a 401 on a request that used a cached token, so
	// it can refresh. Default: none. Not available from a URL.
	BearerToken func(ctx context.Context) (string, error)

	// AllowInsecureAuth permits Basic and Bearer authentication over plain
	// http. Default: false. Digest does not need the flag. Not available
	// from a URL, so a copied URL cannot send a password or token in clear
	// text.
	AllowInsecureAuth bool

	// TLSConfig is used for webdavs. Default: system roots, TLS 1.2 or
	// newer. Not available from a URL, so a copied URL cannot weaken TLS.
	TLSConfig *tls.Config

	// InsecureSkipVerify turns off verification of the server's TLS
	// certificate and host name, for servers with a self-signed certificate
	// such as a home NAS. It is dangerous: anyone on the path can
	// impersonate the server and read or change what you send and get,
	// including credentials. Default false. When TLSConfig is set, a clone
	// of it gets the flag; otherwise the client uses a new configuration
	// with TLS 1.2 as the minimum. Ignored when Transport is set. A warning
	// ("TLS certificate verification is disabled", with the redacted URL)
	// goes to Logger once per [Dial]. Not settable from a URL, so a pasted
	// link cannot turn it on.
	InsecureSkipVerify bool

	// Proxy chooses a proxy for each request. Default:
	// [http.ProxyFromEnvironment]. Not available from a URL.
	Proxy func(*http.Request) (*url.URL, error)

	// Transport replaces the transport built from the timeout and
	// connection fields, which are then ignored. Default: none. Not
	// available from a URL.
	Transport http.RoundTripper

	// DialTimeout bounds connection setup. Default: 10s. Query parameter:
	// dialtimeout.
	DialTimeout time.Duration `url:"dialtimeout"`

	// TLSHandshakeTimeout bounds the TLS handshake. Default: 10s. Query
	// parameter: tlstimeout.
	TLSHandshakeTimeout time.Duration `url:"tlstimeout"`

	// ResponseHeaderTimeout bounds the wait for response headers. Default:
	// 30s. Query parameter: headertimeout.
	ResponseHeaderTimeout time.Duration `url:"headertimeout"`

	// StallTimeout fails a body read when the body has delivered fewer than
	// 64 KiB in this much read time (time the caller spends waiting inside
	// Read; a paused reader never times out). Default 30s. Query parameter:
	// stalltimeout.
	StallTimeout time.Duration `url:"stalltimeout"`

	// RetryTimeout is how long an idempotent request may keep being retried
	// after transient failures. Negative disables retries. Default 1m.
	// Query parameter: retrytimeout.
	RetryTimeout time.Duration `url:"retrytimeout"`

	// MaxConnsPerHost caps connections to the server. Default: 8. Query
	// parameter: maxconns.
	MaxConnsPerHost int `url:"maxconns"`

	// MaxInFlight caps concurrent requests. Default: 16. Query parameter:
	// maxinflight.
	MaxInFlight int `url:"maxinflight"`

	// MaxOpenFiles bounds the regular files open at once. Open waits for
	// a free slot until its context ends; Close of the file frees the
	// slot. A directory holds none. An open file holds no connection
	// between reads, so this is not MaxConnsPerHost. Default: 64, at most
	// 65536. Query parameter: maxopen.
	MaxOpenFiles int `url:"maxopen"`

	// MaxResponseBytes caps the body of a PROPFIND reply, in bytes.
	// Default: 32 MiB. Query parameter: maxresponse.
	MaxResponseBytes int64 `url:"maxresponse"`

	// MaxEntries caps the members of one directory listing (the collection's
	// own response is not counted), the response elements of other
	// multistatus replies, and the members one Changes call collects over all
	// its requests.
	// Default: 100000. Query parameter: maxentries.
	MaxEntries int `url:"maxentries"`

	// MaxXMLDepth caps XML element nesting in a reply. Default: 32. Query
	// parameter: maxxmldepth.
	MaxXMLDepth int `url:"maxxmldepth"`

	// MaxRangeBytes is the largest single Range request, in bytes. A
	// larger ReadAt is split. Default: 8 MiB. Query parameter: maxrange.
	MaxRangeBytes int64 `url:"maxrange"`

	// ReadAheadBytes is the size of the buffer that serves sequential Read
	// calls, in bytes, at most 64 MiB. Negative disables read-ahead.
	// Default 256 KiB. Query parameter: readahead.
	ReadAheadBytes int64 `url:"readahead"`

	// MaxRedirects caps the redirects followed for one request. Default:
	// 5. Query parameter: maxredirects.
	MaxRedirects int `url:"maxredirects"`

	// MaxReadFile caps the size ReadFile accepts, in bytes. Default:
	// 256 MiB. Query parameter: maxreadfile.
	MaxReadFile int64 `url:"maxreadfile"`

	// AllowCrossOriginRedirects follows redirects to another host, without
	// sending credentials. Default: false. Query parameter: crossorigin.
	AllowCrossOriginRedirects bool `url:"crossorigin"`

	// Extensions lists optional non-standard property sets to request.
	// "oc" asks for oc:fileid and oc:size, which Nextcloud and ownCloud
	// serve. Default: none. Query parameter: ext (comma-separated).
	Extensions []string `url:"ext"`

	// DisableSync stops the client from using sync-collection. Default:
	// false. Query parameter: nosync.
	DisableSync bool `url:"nosync"`

	// WatchInterval is the time between the polls of [FS.Watch], from 1s.
	// Each poll is one sync-collection request. Default: 10s. Query
	// parameter: watchinterval.
	WatchInterval time.Duration `url:"watchinterval"`

	// UserAgent is the User-Agent header. Default "github.com/BeatGlow/fs".
	// Query parameter: useragent.
	UserAgent string `url:"useragent"`

	// log is built from fs.WithLogger; the nil Logger logs nothing.
	log logx.Logger

	// state reports connection state changes to the function of
	// fs.WithStateFunc; nil when there is none.
	state *statex.Reporter
}

// Option sets one or more fields of [Options]. Pass options to [Dial] or to
// fs.Open; as an fs.OpenOption an Option applies only to the kinds "webdav"
// and "webdavs". Options apply in the order given, after the URL query.
// Credentials and the logger are not options of this package: pass
// fs.WithCredentials and fs.WithLogger.
type Option func(*Options)

// ApplyOpen implements fs.OpenOption.
func (o Option) ApplyOpen(c *fs.OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, "webdav", "webdavs")
}

// WithBearerToken sets Options.BearerToken.
func WithBearerToken(f func(ctx context.Context) (string, error)) Option {
	return func(o *Options) { o.BearerToken = f }
}

// WithInsecureAuth sets Options.AllowInsecureAuth to true: Basic and Bearer
// may be sent over plain http. It has no URL parameter.
func WithInsecureAuth() Option {
	return func(o *Options) { o.AllowInsecureAuth = true }
}

// WithTLSConfig sets Options.TLSConfig.
func WithTLSConfig(c *tls.Config) Option {
	return func(o *Options) { o.TLSConfig = c }
}

// WithInsecure sets InsecureSkipVerify to true, which skips verification of
// the server's TLS certificate. It is dangerous; see the field. It has no URL
// parameter, and is not the same as [WithInsecureAuth], which allows Basic
// and Bearer authentication over plain http.
func WithInsecure() Option {
	return func(o *Options) { o.InsecureSkipVerify = true }
}

// WithProxy sets Options.Proxy.
func WithProxy(f func(*http.Request) (*url.URL, error)) Option {
	return func(o *Options) { o.Proxy = f }
}

// WithTransport sets Options.Transport.
func WithTransport(t http.RoundTripper) Option {
	return func(o *Options) { o.Transport = t }
}

// WithTimeouts sets the four connection and body timeouts: DialTimeout,
// TLSHandshakeTimeout, ResponseHeaderTimeout and StallTimeout. The URL
// parameters are dialtimeout, tlstimeout, headertimeout and stalltimeout. A
// zero argument leaves that field unchanged.
func WithTimeouts(dial, tlsHandshake, responseHeader, stall time.Duration) Option {
	return func(o *Options) {
		for _, v := range []struct {
			dst *time.Duration
			d   time.Duration
		}{{&o.DialTimeout, dial}, {&o.TLSHandshakeTimeout, tlsHandshake}, {&o.ResponseHeaderTimeout, responseHeader}, {&o.StallTimeout, stall}} {
			if v.d != 0 {
				*v.dst = v.d
			}
		}
	}
}

// WithRetryTimeout sets Options.RetryTimeout (URL parameter retrytimeout).
func WithRetryTimeout(d time.Duration) Option {
	return func(o *Options) { o.RetryTimeout = d }
}

// WithConnLimits sets MaxConnsPerHost and MaxInFlight (URL parameters
// maxconns and maxinflight). A zero argument leaves that field unchanged.
func WithConnLimits(maxConnsPerHost, maxInFlight int) Option {
	return func(o *Options) {
		if maxConnsPerHost != 0 {
			o.MaxConnsPerHost = maxConnsPerHost
		}
		if maxInFlight != 0 {
			o.MaxInFlight = maxInFlight
		}
	}
}

// WithMaxOpenFiles sets Options.MaxOpenFiles (URL parameter maxopen). Zero
// leaves the field unchanged.
func WithMaxOpenFiles(n int) Option {
	return func(o *Options) {
		if n != 0 {
			o.MaxOpenFiles = n
		}
	}
}

// WithMaxRangeBytes sets Options.MaxRangeBytes (URL parameter maxrange).
func WithMaxRangeBytes(n int64) Option {
	return func(o *Options) { o.MaxRangeBytes = n }
}

// WithReadAhead sets Options.ReadAheadBytes (URL parameter readahead).
func WithReadAhead(n int64) Option {
	return func(o *Options) { o.ReadAheadBytes = n }
}

// WithMaxRedirects sets Options.MaxRedirects (URL parameter maxredirects).
func WithMaxRedirects(n int) Option {
	return func(o *Options) { o.MaxRedirects = n }
}

// WithCrossOriginRedirects sets Options.AllowCrossOriginRedirects to true
// (URL parameter crossorigin).
func WithCrossOriginRedirects() Option {
	return func(o *Options) { o.AllowCrossOriginRedirects = true }
}

// WithUserAgent sets Options.UserAgent (URL parameter useragent).
func WithUserAgent(s string) Option {
	return func(o *Options) { o.UserAgent = s }
}

// WithMaxReadFile sets Options.MaxReadFile (URL parameter maxreadfile).
func WithMaxReadFile(n int64) Option {
	return func(o *Options) { o.MaxReadFile = n }
}

// WithListingLimits sets the limits on a PROPFIND reply: MaxResponseBytes,
// MaxEntries and MaxXMLDepth. The URL parameters are maxresponse,
// maxentries and maxxmldepth. A zero argument leaves that field unchanged.
func WithListingLimits(maxBytes int64, maxEntries, maxDepth int) Option {
	return func(o *Options) {
		if maxBytes != 0 {
			o.MaxResponseBytes = maxBytes
		}
		if maxEntries != 0 {
			o.MaxEntries = maxEntries
		}
		if maxDepth != 0 {
			o.MaxXMLDepth = maxDepth
		}
	}
}

// WithExtensions sets Options.Extensions (URL parameter ext). Only "oc" is
// known.
func WithExtensions(names ...string) Option {
	return func(o *Options) { o.Extensions = slices.Clone(names) }
}

// WithNoSync sets Options.DisableSync to true (URL parameter nosync).
func WithNoSync() Option {
	return func(o *Options) { o.DisableSync = true }
}

// WithWatchInterval sets Options.WatchInterval (URL parameter
// watchinterval).
func WithWatchInterval(d time.Duration) Option {
	return func(o *Options) { o.WatchInterval = d }
}

// resolved returns a copy of o with every default applied and every value
// checked. It is the only place where defaults are chosen.
func (o *Options) resolved() (Options, error) {
	var r Options
	if o != nil {
		r = *o
	}
	for _, d := range []struct {
		name string
		v    *time.Duration
		def  time.Duration
	}{
		{"DialTimeout", &r.DialTimeout, DefaultDialTimeout},
		{"TLSHandshakeTimeout", &r.TLSHandshakeTimeout, DefaultTLSHandshakeTimeout},
		{"ResponseHeaderTimeout", &r.ResponseHeaderTimeout, DefaultResponseHeaderTimeout},
		{"StallTimeout", &r.StallTimeout, DefaultStallTimeout},
	} {
		if *d.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, d.name)
		}
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	// A negative RetryTimeout disables retries.
	if r.RetryTimeout == 0 {
		r.RetryTimeout = DefaultRetryTimeout
	}
	for _, n := range []struct {
		name string
		v    *int
		def  int
	}{
		{"MaxConnsPerHost", &r.MaxConnsPerHost, DefaultMaxConnsPerHost},
		{"MaxInFlight", &r.MaxInFlight, DefaultMaxInFlight},
		{"MaxOpenFiles", &r.MaxOpenFiles, DefaultMaxOpenFiles},
		{"MaxEntries", &r.MaxEntries, DefaultMaxEntries},
		{"MaxXMLDepth", &r.MaxXMLDepth, DefaultMaxXMLDepth},
		{"MaxRedirects", &r.MaxRedirects, DefaultMaxRedirects},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, n.name)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
	}
	if r.MaxOpenFiles > maxMaxOpenFiles {
		return r, fmt.Errorf("%w: MaxOpenFiles %d exceeds %d", errInvalidOption, r.MaxOpenFiles, maxMaxOpenFiles)
	}
	for _, n := range []struct {
		name string
		v    *int64
		def  int64
	}{
		{"MaxResponseBytes", &r.MaxResponseBytes, DefaultMaxResponseBytes},
		{"MaxRangeBytes", &r.MaxRangeBytes, DefaultMaxRangeBytes},
		{"MaxReadFile", &r.MaxReadFile, DefaultMaxReadFile},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("%w: %s is negative", errInvalidOption, n.name)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
	}
	if r.WatchInterval == 0 {
		r.WatchInterval = DefaultWatchInterval
	}
	if r.WatchInterval < minWatchInterval {
		return r, fmt.Errorf("%w: WatchInterval %v is below %v", errInvalidOption, r.WatchInterval, minWatchInterval)
	}
	if r.ReadAheadBytes == 0 {
		r.ReadAheadBytes = DefaultReadAheadBytes
	}
	if r.ReadAheadBytes > maxReadAheadBytes {
		return r, fmt.Errorf("%w: ReadAheadBytes %d exceeds %d", errInvalidOption, r.ReadAheadBytes, maxReadAheadBytes)
	}
	if r.UserAgent == "" {
		r.UserAgent = DefaultUserAgent
	}
	for _, e := range r.Extensions {
		if e != "oc" {
			return r, fmt.Errorf("%w: unknown extension %q (known: oc)", errInvalidOption, e)
		}
	}
	return r, nil
}

// tlsConfig returns the TLS configuration for the transport. With
// InsecureSkipVerify it is a copy of TLSConfig that skips verification.
func (o *Options) tlsConfig() *tls.Config {
	base := o.TLSConfig
	if base == nil && o.roots != nil {
		base = &tls.Config{RootCAs: o.roots, MinVersion: tls.VersionTLS12}
	}
	if !o.InsecureSkipVerify {
		return base
	}
	c := base.Clone()
	if c == nil {
		c = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	c.InsecureSkipVerify = true //nolint:gosec // opt-in through WithInsecure, warned about in Dial
	return c
}

// httpConfig returns the httpx configuration for resolved options o.
func (o *Options) httpConfig() httpx.Config {
	return httpx.Config{
		TLSConfig:             o.tlsConfig(),
		Trust:                 o.trust,
		Address:               o.addr,
		Proxy:                 o.Proxy,
		Transport:             o.Transport,
		DialTimeout:           o.DialTimeout,
		TLSHandshakeTimeout:   o.TLSHandshakeTimeout,
		ResponseHeaderTimeout: o.ResponseHeaderTimeout,
		StallTimeout:          o.StallTimeout,
		RetryTimeout:          o.RetryTimeout,
		MaxConnsPerHost:       o.MaxConnsPerHost,
		MaxInFlight:           o.MaxInFlight,
		MaxRedirects:          o.MaxRedirects,
		AllowCrossOrigin:      o.AllowCrossOriginRedirects,
		UserAgent:             o.UserAgent,
		Logger:                o.log,
		Auth: &httpx.Auth{
			URL:               o.reqURL,
			Name:              o.name,
			Credentials:       o.creds,
			Bearer:            o.BearerToken,
			AllowInsecureAuth: o.AllowInsecureAuth,
		},
	}
}

// maxMaxOpenFiles is the largest accepted MaxOpenFiles.
const maxMaxOpenFiles = 1 << 16

// maxReadAheadBytes is the largest accepted ReadAheadBytes.
const maxReadAheadBytes = 64 << 20

// errInvalidOption wraps option errors so [errors.Is](err, fs.ErrInvalid)
// holds.
var errInvalidOption = fmt.Errorf("webdav: invalid option: %w", fs.ErrInvalid)

var errNoHost = errors.New("webdav: URL has no host")
