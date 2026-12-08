package webdav

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"personal/fs"
	"personal/fs/internal/httpx"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultDialTimeout           = 10 * time.Second
	DefaultTLSHandshakeTimeout   = 10 * time.Second
	DefaultResponseHeaderTimeout = 30 * time.Second
	DefaultStallTimeout          = 30 * time.Second
	DefaultRetryTimeout          = time.Minute
	DefaultMaxConnsPerHost       = 8
	DefaultMaxInFlight           = 16
	DefaultMaxResponseBytes      = 32 << 20
	DefaultMaxEntries            = 200000
	DefaultMaxXMLDepth           = 32
	DefaultMaxRangeBytes         = 8 << 20
	DefaultReadAheadBytes        = 1 << 20
	DefaultMaxRedirects          = 5
	DefaultMaxReadFile           = 256 << 20
	DefaultUserAgent             = "personal-fs-webdav/1"
)

// Options configures [Dial]. A nil *Options and the zero value both select
// the defaults. Fields with a url tag can also be set from the query string
// of a webdav:// or webdavs:// URL passed to fs.Open; the others only from
// Go code.
type Options struct {
	// Credentials supplies the user name and password when the server
	// answers 401 with a Basic or Digest challenge. It is called lazily,
	// with Attempt counting from 1 for each host and realm, and the result
	// is cached for the life of the FS. The client gives up after
	// fs.ErrNoCredentials or 3 attempts. Default: none. Not available from
	// a URL; a password in the URL is the static alternative.
	Credentials fs.CredentialsProvider

	// BearerToken returns the token for "Authorization: Bearer". It is
	// called again after a 401 on a request that used a cached token, so
	// it can refresh. Default: none. Not available from a URL.
	BearerToken func(ctx context.Context) (string, error)

	// AllowInsecureBasic permits Basic authentication over plain http.
	// Default: false. Not available from a URL, so a copied URL cannot send
	// a password in clear text.
	AllowInsecureBasic bool

	// TLSConfig is used for webdavs. Default: system roots, TLS 1.2 or
	// newer. Not available from a URL, so a copied URL cannot weaken TLS.
	TLSConfig *tls.Config

	// Proxy chooses a proxy for each request. Default:
	// http.ProxyFromEnvironment. Not available from a URL.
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

	// StallTimeout fails a body read that receives no bytes for this long.
	// Default: 30s; a negative value disables it. Query parameter:
	// stalltimeout.
	StallTimeout time.Duration `url:"stalltimeout"`

	// RetryTimeout is the total budget for retrying one request. Default:
	// 1m; a negative value disables retries. Query parameter: retrytimeout.
	RetryTimeout time.Duration `url:"retrytimeout"`

	// MaxConnsPerHost caps connections to the server. Default: 8. Query
	// parameter: maxconns.
	MaxConnsPerHost int `url:"maxconns"`

	// MaxInFlight caps concurrent requests. Default: 16. Query parameter:
	// maxinflight.
	MaxInFlight int `url:"maxinflight"`

	// MaxResponseBytes caps the body of a PROPFIND reply, in bytes.
	// Default: 32 MiB. Query parameter: maxresponse.
	MaxResponseBytes int64 `url:"maxresponse"`

	// MaxEntries caps the response elements in one multistatus reply.
	// Default: 200000. Query parameter: maxentries.
	MaxEntries int `url:"maxentries"`

	// MaxXMLDepth caps XML element nesting in a reply. Default: 32. Query
	// parameter: maxxmldepth.
	MaxXMLDepth int `url:"maxxmldepth"`

	// MaxRangeBytes is the largest single Range request, in bytes. A
	// larger ReadAt is split. Default: 8 MiB. Query parameter: maxrange.
	MaxRangeBytes int64 `url:"maxrange"`

	// ReadAheadBytes is the request size for sequential Read calls, in
	// bytes. Default: 1 MiB. Query parameter: readahead.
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

	// UserAgent is sent on every request. Default: "personal-fs-webdav/1".
	// Query parameter: useragent.
	UserAgent string `url:"useragent"`

	// Logger receives debug and retry messages. Default: discard. Not
	// available from a URL.
	Logger *slog.Logger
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
	} {
		if *d.v < 0 {
			return r, fmt.Errorf("webdav: Options.%s is negative", d.name)
		}
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	// Negative StallTimeout and RetryTimeout mean "disabled".
	if r.StallTimeout == 0 {
		r.StallTimeout = DefaultStallTimeout
	}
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
		{"MaxEntries", &r.MaxEntries, DefaultMaxEntries},
		{"MaxXMLDepth", &r.MaxXMLDepth, DefaultMaxXMLDepth},
		{"MaxRedirects", &r.MaxRedirects, DefaultMaxRedirects},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("webdav: Options.%s is negative", n.name)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
	}
	for _, n := range []struct {
		name string
		v    *int64
		def  int64
	}{
		{"MaxResponseBytes", &r.MaxResponseBytes, DefaultMaxResponseBytes},
		{"MaxRangeBytes", &r.MaxRangeBytes, DefaultMaxRangeBytes},
		{"ReadAheadBytes", &r.ReadAheadBytes, DefaultReadAheadBytes},
		{"MaxReadFile", &r.MaxReadFile, DefaultMaxReadFile},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("webdav: Options.%s is negative", n.name)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
	}
	if r.UserAgent == "" {
		r.UserAgent = DefaultUserAgent
	}
	for _, e := range r.Extensions {
		if e != "oc" {
			return r, fmt.Errorf("webdav: unknown extension %q (known: oc)", e)
		}
	}
	return r, nil
}

// httpConfig returns the httpx configuration for resolved options o.
func (o *Options) httpConfig() httpx.Config {
	return httpx.Config{
		TLSConfig:             o.TLSConfig,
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
		Logger:                o.Logger,
		Auth: &httpx.Auth{
			Kind:               "webdav",
			Credentials:        o.Credentials,
			Bearer:             o.BearerToken,
			AllowInsecureBasic: o.AllowInsecureBasic,
		},
	}
}

var errNoHost = errors.New("webdav: URL has no host")
