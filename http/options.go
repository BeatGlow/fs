package http

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http/internal/index"
	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultMaxListingBytes       = 16 << 20
	DefaultMaxEntries            = defaults.MaxEntries
	DefaultDialTimeout           = defaults.DialTimeout
	DefaultTLSHandshakeTimeout   = defaults.TLSHandshakeTimeout
	DefaultResponseHeaderTimeout = defaults.CallTimeout
	DefaultStallTimeout          = defaults.StallTimeout
	DefaultRetryTimeout          = defaults.RetryTimeout
	DefaultMaxConnsPerHost       = httpx.DefaultMaxConnsPerHost
	DefaultMaxInFlight           = httpx.DefaultMaxInFlight
	DefaultMaxRangeBytes         = httpx.DefaultMaxRangeBytes
	DefaultReadAheadBytes        = httpx.DefaultReadAheadBytes
	DefaultMaxRedirects          = httpx.DefaultMaxRedirects
	DefaultMaxReadFile           = defaults.MaxReadFile
	DefaultMaxOpenFiles          = defaults.MaxOpenFiles
	maxReadAheadBytes            = 64 << 20
	DefaultUserAgent             = defaults.UserAgent
)

// Options configures [Dial]. A nil *Options and the zero value both select
// the defaults. Fields with a url tag can also be set from the query string
// of an http:// or https:// URL passed to [fs.Open]; the others only from Go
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

	// ProbeJSONQuery asks for "dir/?json" (lighttpd 1.4.79 and later) once
	// when a directory answers with HTML, and prefers that JSON. Default
	// false. Query parameter: probejson.
	ProbeJSONQuery bool `url:"probejson"`

	// HTMLTimeZone is the IANA zone name used for the times in HTML
	// listings, which carry none, for example "Europe/Amsterdam". Default
	// "UTC". Query parameter: tz.
	HTMLTimeZone string `url:"tz"`

	// creds answers authentication challenges. It comes from
	// [fs.WithCredentials]; nil means only the user name and password in the
	// URL, if any, are used.
	creds fs.CredentialsProvider

	// reqURL is the opened URL without its password, for credentials and
	// trust requests; name is the advertised server name. roots and trust
	// come from [fs.WithRootCAs] and the trust helpers.
	reqURL *url.URL
	name   string
	roots  *x509.CertPool

	// addr is the address from [fs.WithAddress], or invalid.
	addr  netip.Addr
	trust *httpx.Trust

	// BearerToken returns a token for servers that ask for Bearer
	// authentication. Default nil: Bearer is not offered. Not settable
	// from a URL.
	BearerToken func(ctx context.Context) (string, error)

	// AllowInsecureAuth permits Basic and Bearer authentication over plain
	// http. Default false: both are only sent over TLS. Digest does not
	// need the flag. Not settable from a URL.
	AllowInsecureAuth bool

	// TLSConfig configures TLS. Nil means system roots and TLS 1.2 or
	// later. Not settable from a URL.
	TLSConfig *tls.Config

	// InsecureSkipVerify turns off verification of the server's TLS certificate
	// and host name, for servers with a self-signed certificate such as a home
	// NAS. It is dangerous: anyone on the path can impersonate the server and read
	// or change what you send and get, including credentials. Default false. When
	// TLSConfig is set, a clone of it gets the flag; otherwise the client uses a
	// new configuration with TLS 1.2 as the minimum. Ignored when Transport is
	// set. A warning ("TLS certificate verification is disabled", with the
	// redacted URL) goes to the logger of [fs.WithLogger] once per [Dial], if
	// there is one. Not settable from a URL, so a pasted link cannot turn it on.
	InsecureSkipVerify bool

	// Proxy chooses the proxy for a request. Nil means
	// [net/http.ProxyFromEnvironment]. Not settable from a URL.
	Proxy func(*http.Request) (*url.URL, error)

	// Transport replaces the transport the client would build, and with
	// it the timeout, TLS and proxy fields above. Default nil. Not
	// settable from a URL.
	Transport http.RoundTripper

	// log is built from [fs.WithLogger]; the nil Logger logs nothing.
	log logx.Logger

	// state reports connection state changes to the function of
	// fs.WithStateFunc; nil when there is none.
	state *statex.Reporter

	// DialTimeout bounds establishing a connection. Default 10s. Query
	// parameter: dialtimeout.
	DialTimeout time.Duration `url:"dialtimeout"`

	// TLSHandshakeTimeout bounds the TLS handshake. Default 10s. Query
	// parameter: tlstimeout.
	TLSHandshakeTimeout time.Duration `url:"tlstimeout"`

	// ResponseHeaderTimeout bounds the wait for response headers after the
	// request is sent. Default 30s. Query parameter: headertimeout.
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

	// MaxConnsPerHost caps concurrent connections to the server. Default
	// 8. Query parameter: maxconns.
	MaxConnsPerHost int `url:"maxconns"`

	// MaxInFlight caps concurrent requests of this file system. Default
	// 16. Query parameter: maxinflight.
	MaxInFlight int `url:"maxinflight"`

	// MaxOpenFiles bounds the regular files open at once. Open waits for
	// a free slot until its context ends; Close of the file frees the
	// slot. A directory holds none. An open file holds no connection
	// between reads, so this is not MaxConnsPerHost. Default 64, at most
	// 65536. Query parameter: maxopen.
	MaxOpenFiles int `url:"maxopen"`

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

	// MaxReadFile caps the size of a file that ReadFile accepts, in bytes.
	// A larger file fails before any of it is read, with an error that
	// matches [fs.ErrInvalid]; the cap also applies while reading, whatever
	// size the server announced. Use Open and Read to stream bigger files.
	// Default 256 MiB. Query parameter: maxreadfile.
	MaxReadFile int64 `url:"maxreadfile"`

	// StatMissing makes DirEntry.Info fetch what a listing left out. An entry that
	// is a file without an exact size (Generic and rounded HTML listings, and any
	// page without a size column) answers Info with one HEAD request, made on the
	// first call and then cached. [fs.EntryInfoContext](ctx, entry) does the same
	// under a context. This costs one request per file that is inspected, so it
	// suits walks that need sizes for few files. Default false: Info returns what
	// the listing says, and Attr.SizeExact tells whether to trust the size. Query
	// parameter: statmissing.
	StatMissing bool `url:"statmissing"`

	// UserAgent is the User-Agent header. Default "github.com/BeatGlow/fs". Query
	// parameter: useragent.
	UserAgent string `url:"useragent"`
}

// Option sets one or more fields of [Options]. Pass options to [Dial], or to
// [fs.Open] next to a URL: they apply after the URL's query parameters, in the
// order given, so the last one wins. An Option implements [fs.OpenOption] for
// the kinds "http" and "https"; [fs.Open] rejects it for any other kind with
// [fs.ErrOptionKind].
//
// Credentials and the logger are not options of this package: pass
// [fs.WithCredentials] and [fs.WithLogger].
type Option func(*Options)

// ApplyOpen implements [fs.OpenOption].
func (o Option) ApplyOpen(c *fs.OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, "http", "https")
}

// apply runs opts on o in order.
func (o *Options) apply(opts []Option) {
	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}
}

// WithFormat sets [Format], the listing format. URL parameter: format.
func WithFormat(f Format) Option { return func(o *Options) { o.Format = f } }

// WithListingLimits sets MaxListingBytes and MaxEntries. A zero argument
// leaves that field as it was. URL parameters: maxlisting and maxentries.
func WithListingLimits(maxBytes int64, maxEntries int) Option {
	return func(o *Options) {
		if maxBytes != 0 {
			o.MaxListingBytes = maxBytes
		}
		if maxEntries != 0 {
			o.MaxEntries = maxEntries
		}
	}
}

// WithProbeJSONQuery sets ProbeJSONQuery to true. URL parameter: probejson.
func WithProbeJSONQuery() Option { return func(o *Options) { o.ProbeJSONQuery = true } }

// WithHTMLTimeZone sets HTMLTimeZone, an IANA zone name. URL parameter: tz.
func WithHTMLTimeZone(name string) Option { return func(o *Options) { o.HTMLTimeZone = name } }

// WithStatMissing sets StatMissing to true: DirEntry.Info fetches sizes the
// listing lacks, at one HEAD request per file. URL parameter: statmissing.
func WithStatMissing() Option { return func(o *Options) { o.StatMissing = true } }

// WithBearerToken sets BearerToken, the hook that returns a token for Bearer
// authentication. It has no URL parameter.
func WithBearerToken(token func(ctx context.Context) (string, error)) Option {
	return func(o *Options) { o.BearerToken = token }
}

// WithInsecureAuth sets AllowInsecureAuth to true, which permits Basic and
// Bearer authentication over plain http. It has no URL parameter.
func WithInsecureAuth() Option { return func(o *Options) { o.AllowInsecureAuth = true } }

// WithInsecure sets InsecureSkipVerify to true, which skips verification of
// the server's TLS certificate. It is dangerous; see the field. It has no URL
// parameter, and is not the same as [WithInsecureAuth], which allows Basic
// and Bearer authentication over plain http.
func WithInsecure() Option { return func(o *Options) { o.InsecureSkipVerify = true } }

// WithTLSConfig sets TLSConfig. It has no URL parameter.
func WithTLSConfig(c *tls.Config) Option { return func(o *Options) { o.TLSConfig = c } }

// WithProxy sets Proxy, the per-request proxy chooser. It has no URL
// parameter.
func WithProxy(proxy func(*http.Request) (*url.URL, error)) Option {
	return func(o *Options) { o.Proxy = proxy }
}

// WithTransport sets Transport, which replaces the transport the client would
// build. It has no URL parameter.
func WithTransport(rt http.RoundTripper) Option { return func(o *Options) { o.Transport = rt } }

// WithTimeouts sets DialTimeout, TLSHandshakeTimeout, ResponseHeaderTimeout
// and StallTimeout. A zero argument leaves that field as it was; a negative
// stall disables the stall timer. URL parameters: dialtimeout, tlstimeout,
// headertimeout and stalltimeout.
func WithTimeouts(dial, tlsHandshake, responseHeader, stall time.Duration) Option {
	return func(o *Options) {
		setIfNonZero(&o.DialTimeout, dial)
		setIfNonZero(&o.TLSHandshakeTimeout, tlsHandshake)
		setIfNonZero(&o.ResponseHeaderTimeout, responseHeader)
		setIfNonZero(&o.StallTimeout, stall)
	}
}

// WithRetryTimeout sets RetryTimeout; negative disables retries. URL
// parameter: retrytimeout.
func WithRetryTimeout(d time.Duration) Option { return func(o *Options) { o.RetryTimeout = d } }

// WithConnLimits sets MaxConnsPerHost and MaxInFlight. A zero argument leaves
// that field as it was. URL parameters: maxconns and maxinflight.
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

// WithMaxOpenFiles sets MaxOpenFiles, the regular files open at once. Zero
// leaves the field as it was. URL parameter: maxopen.
func WithMaxOpenFiles(n int) Option {
	return func(o *Options) {
		if n != 0 {
			o.MaxOpenFiles = n
		}
	}
}

// WithMaxRangeBytes sets MaxRangeBytes, the most bytes one Range request asks
// for. URL parameter: maxrange.
func WithMaxRangeBytes(n int64) Option { return func(o *Options) { o.MaxRangeBytes = n } }

// WithReadAhead sets ReadAheadBytes, the buffer behind sequential Read calls;
// negative disables it. URL parameter: readahead.
func WithReadAhead(n int64) Option { return func(o *Options) { o.ReadAheadBytes = n } }

// WithMaxReadFile sets MaxReadFile, the largest file ReadFile accepts. URL
// parameter: maxreadfile.
func WithMaxReadFile(n int64) Option { return func(o *Options) { o.MaxReadFile = n } }

// WithMaxRedirects sets MaxRedirects. URL parameter: maxredirects.
func WithMaxRedirects(n int) Option { return func(o *Options) { o.MaxRedirects = n } }

// WithUserAgent sets UserAgent. URL parameter: useragent.
func WithUserAgent(ua string) Option { return func(o *Options) { o.UserAgent = ua } }

func setIfNonZero(p *time.Duration, d time.Duration) {
	if d != 0 {
		*p = d
	}
}

// settings is [Options] with every default applied.
type settings struct {
	Options
	loc *time.Location
}

func (s settings) limits() index.Limits {
	return index.Limits{MaxBytes: s.MaxListingBytes, MaxEntries: s.MaxEntries}
}

// errInvalidOption wraps option errors so [errors.Is](err, [fs.ErrInvalid])
// holds.
var errInvalidOption = fmt.Errorf("http: invalid option: %w", fs.ErrInvalid)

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
		{"MaxOpenFiles", s.MaxOpenFiles < 0},
		{"MaxRangeBytes", s.MaxRangeBytes < 0},
		{"MaxReadFile", s.MaxReadFile < 0},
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
	setInt(&s.MaxOpenFiles, DefaultMaxOpenFiles)
	if s.MaxOpenFiles > maxMaxOpenFiles {
		return s, fmt.Errorf("%w: MaxOpenFiles %d exceeds %d", errInvalidOption, s.MaxOpenFiles, maxMaxOpenFiles)
	}
	setInt64(&s.MaxRangeBytes, DefaultMaxRangeBytes)
	setInt64(&s.MaxReadFile, DefaultMaxReadFile)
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

// tlsConfig returns the configuration for https: TLSConfig, cloned and
// marked insecure if requested, or a new one when InsecureSkipVerify is the
// only setting. It returns nil for the defaults.
func (s settings) tlsConfig() *tls.Config {
	base := s.TLSConfig
	if base == nil && s.roots != nil {
		base = &tls.Config{RootCAs: s.roots, MinVersion: tls.VersionTLS12}
	}
	if !s.InsecureSkipVerify {
		return base
	}
	var c *tls.Config
	if base != nil {
		c = base.Clone()
	} else {
		c = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	c.InsecureSkipVerify = true //nolint:gosec // opt-in through WithInsecure for self-signed servers; documented as dangerous
	return c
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

// maxMaxOpenFiles is the largest accepted MaxOpenFiles.
const maxMaxOpenFiles = 1 << 16
