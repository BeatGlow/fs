package http

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	nethttp "net/http"
	"net/url"
	"time"

	pfs "personal/fs"
	"personal/fs/http/internal/index"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultMaxListingBytes       = 16 << 20
	DefaultMaxEntries            = 100000
	DefaultDialTimeout           = 10 * time.Second
	DefaultTLSHandshakeTimeout   = 10 * time.Second
	DefaultResponseHeaderTimeout = 30 * time.Second
	DefaultStallTimeout          = 30 * time.Second
	DefaultRetryTimeout          = time.Minute
	DefaultMaxConnsPerHost       = 8
	DefaultMaxInFlight           = 16
	DefaultMaxRangeBytes         = 8 << 20
	DefaultReadAheadBytes        = 256 << 10
	DefaultMaxRedirects          = 5
	maxReadAheadBytes            = 64 << 20
	DefaultUserAgent             = "personal/fs"
)

// Options configures [Dial]. A nil *Options and the zero value both select
// the defaults. Fields with a url tag can also be set from the query string
// of an http:// or https:// URL passed to fs.Open; the others only from Go
// code. A negative value is an error unless the field says otherwise.
type Options struct {
	// Format forces a listing format: "auto", "json", "xml" or "html".
	// Default "auto": ask with an Accept header, then pick the parser from
	// the response Content-Type or, for text/plain, from the body.
	// Query parameter: format.
	Format Format `url:"format"`

	// MaxListingBytes caps the size of one listing page. Larger pages fail
	// with an error. Default 16 MiB. Query parameter: maxlisting.
	MaxListingBytes int64 `url:"maxlisting"`

	// MaxEntries caps the entries read from one listing. More entries
	// fail the read. Default 100000. Query parameter: maxentries.
	MaxEntries int `url:"maxentries"`

	// ProbeJSONQuery asks for "dir/?json" (lighttpd 1.4.72 and later) once
	// when a directory answers with HTML, and prefers that JSON. Default
	// false. Query parameter: probejson.
	ProbeJSONQuery bool `url:"probejson"`

	// HTMLTimeZone is the IANA zone name used for the times in HTML
	// listings, which carry none, for example "Europe/Amsterdam". Default
	// "UTC". Query parameter: tz.
	HTMLTimeZone string `url:"tz"`

	// Credentials answers authentication challenges. Nil means only the
	// user name and password in the URL, if any, are used. Not settable
	// from a URL.
	Credentials pfs.CredentialsProvider

	// BearerToken returns a token for servers that ask for Bearer
	// authentication. Default nil: Bearer is not offered. Not settable
	// from a URL.
	BearerToken func(ctx context.Context) (string, error)

	// AllowInsecureBasic permits Basic authentication over plain http.
	// Default false: Basic is only sent over TLS. Not settable from a URL.
	AllowInsecureBasic bool

	// TLSConfig configures TLS. Nil means system roots and TLS 1.2 or
	// later. Not settable from a URL.
	TLSConfig *tls.Config

	// Proxy chooses the proxy for a request. Nil means
	// net/http.ProxyFromEnvironment. Not settable from a URL.
	Proxy func(*nethttp.Request) (*url.URL, error)

	// Transport replaces the transport the client would build, and with
	// it the timeout, TLS and proxy fields above. Default nil. Not
	// settable from a URL.
	Transport nethttp.RoundTripper

	// Logger receives debug messages. Nil discards them. Not settable
	// from a URL.
	Logger *slog.Logger

	// DialTimeout bounds establishing a connection. Default 10s. Query
	// parameter: dialtimeout.
	DialTimeout time.Duration `url:"dialtimeout"`

	// TLSHandshakeTimeout bounds the TLS handshake. Default 10s. Query
	// parameter: tlstimeout.
	TLSHandshakeTimeout time.Duration `url:"tlstimeout"`

	// ResponseHeaderTimeout bounds the wait for response headers after the
	// request is sent. Default 30s. Query parameter: headertimeout.
	ResponseHeaderTimeout time.Duration `url:"headertimeout"`

	// StallTimeout fails a body read that receives no bytes for this long.
	// Default 30s. Query parameter: stalltimeout.
	StallTimeout time.Duration `url:"stalltimeout"`

	// RetryTimeout is how long an idempotent request may keep being retried
	// after transient failures. Negative disables retries. Default 1m.
	// Query parameter: retrytimeout.
	RetryTimeout time.Duration `url:"retrytimeout"`

	// MaxConnsPerHost caps concurrent connections to the server. Default
	// 8. Query parameter: maxconns.
	MaxConnsPerHost int `url:"maxconns"`

	// MaxInFlight caps concurrent requests of this file system. Default
	// 16. Query parameter: maxinflight.
	MaxInFlight int `url:"maxinflight"`

	// MaxRangeBytes is the most bytes one Range request asks for. Larger
	// reads are split. Default 8 MiB. Query parameter: maxrange.
	MaxRangeBytes int64 `url:"maxrange"`

	// ReadAheadBytes is the size of the buffer that serves sequential Read
	// calls, in bytes, at most 64 MiB. Negative disables read-ahead. Default
	// 256 KiB. Query parameter: readahead.
	ReadAheadBytes int64 `url:"readahead"`

	// MaxRedirects caps the redirects followed for one request. Default 5.
	// Query parameter: maxredirects.
	MaxRedirects int `url:"maxredirects"`

	// StatMissing makes DirEntry.Info fetch what a listing left out. An
	// entry that is a file without an exact size (Generic and rounded HTML
	// listings, and any page without a size column) answers Info with one
	// HEAD request, made on the first call and then cached. The entry's
	// InfoContext(ctx) method does the same under a context. This costs one
	// request per file that is inspected, so it suits walks that need sizes
	// for few files. Default false: Info returns what the listing says, and
	// Attr.SizeExact tells whether to trust the size. Query parameter:
	// statmissing.
	StatMissing bool `url:"statmissing"`

	// UserAgent is the User-Agent header. Default "personal/fs". Query
	// parameter: useragent.
	UserAgent string `url:"useragent"`
}

// settings is Options with every default applied.
type settings struct {
	Options
	loc *time.Location
}

func (s settings) limits() index.Limits {
	return index.Limits{MaxBytes: s.MaxListingBytes, MaxEntries: s.MaxEntries}
}

// errInvalidOption wraps option errors so errors.Is(err, fs.ErrInvalid) holds.
var errInvalidOption = fmt.Errorf("http: invalid option: %w", pfs.ErrInvalid)

// resolved validates o and returns it with defaults filled in. It does not
// change o.
func (o *Options) resolved() (settings, error) {
	s := settings{Options: *o}
	if s.Format < FormatAuto || s.Format > FormatHTML {
		return s, fmt.Errorf("%w: Format %d", errInvalidOption, int(s.Format))
	}
	checks := []struct {
		name string
		neg  bool
	}{
		{"MaxListingBytes", s.MaxListingBytes < 0},
		{"MaxEntries", s.MaxEntries < 0},
		{"DialTimeout", s.DialTimeout < 0},
		{"TLSHandshakeTimeout", s.TLSHandshakeTimeout < 0},
		{"ResponseHeaderTimeout", s.ResponseHeaderTimeout < 0},
		{"StallTimeout", s.StallTimeout < 0},
		{"MaxConnsPerHost", s.MaxConnsPerHost < 0},
		{"MaxInFlight", s.MaxInFlight < 0},
		{"MaxRangeBytes", s.MaxRangeBytes < 0},
		{"MaxRedirects", s.MaxRedirects < 0},
	}
	for _, c := range checks {
		if c.neg {
			return s, fmt.Errorf("%w: %s is negative", errInvalidOption, c.name)
		}
	}
	setInt64(&s.MaxListingBytes, DefaultMaxListingBytes)
	setInt(&s.MaxEntries, DefaultMaxEntries)
	setDur(&s.DialTimeout, DefaultDialTimeout)
	setDur(&s.TLSHandshakeTimeout, DefaultTLSHandshakeTimeout)
	setDur(&s.ResponseHeaderTimeout, DefaultResponseHeaderTimeout)
	setDur(&s.StallTimeout, DefaultStallTimeout)
	if s.RetryTimeout == 0 {
		s.RetryTimeout = DefaultRetryTimeout
	}
	setInt(&s.MaxConnsPerHost, DefaultMaxConnsPerHost)
	setInt(&s.MaxInFlight, DefaultMaxInFlight)
	setInt64(&s.MaxRangeBytes, DefaultMaxRangeBytes)
	if s.ReadAheadBytes == 0 {
		s.ReadAheadBytes = DefaultReadAheadBytes
	}
	if s.ReadAheadBytes > maxReadAheadBytes {
		return s, fmt.Errorf("%w: ReadAheadBytes %d exceeds %d", errInvalidOption, s.ReadAheadBytes, maxReadAheadBytes)
	}
	setInt(&s.MaxRedirects, DefaultMaxRedirects)
	if s.UserAgent == "" {
		s.UserAgent = DefaultUserAgent
	}
	s.loc = time.UTC
	if s.HTMLTimeZone != "" {
		loc, err := time.LoadLocation(s.HTMLTimeZone)
		if err != nil {
			return s, fmt.Errorf("%w: HTMLTimeZone %q: %w", errInvalidOption, s.HTMLTimeZone, err)
		}
		s.loc = loc
	}
	return s, nil
}

func setInt(p *int, def int) {
	if *p == 0 {
		*p = def
	}
}

func setInt64(p *int64, def int64) {
	if *p == 0 {
		*p = def
	}
}

func setDur(p *time.Duration, def time.Duration) {
	if *p == 0 {
		*p = def
	}
}
