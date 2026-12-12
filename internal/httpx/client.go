package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
)

// Defaults shared by the http and webdav packages, which export them as
// their own Default* constants. Config applies the first three to zero
// fields.
const (
	// DefaultMaxConnsPerHost caps concurrent connections to one server.
	DefaultMaxConnsPerHost = 8

	// DefaultMaxInFlight caps concurrent requests of one file system.
	DefaultMaxInFlight = 16

	// DefaultMaxRedirects caps the redirects followed for one request.
	DefaultMaxRedirects = 5

	// DefaultMaxRangeBytes is the largest single Range request: 8 MiB.
	DefaultMaxRangeBytes = 8 << 20

	// DefaultReadAheadBytes is the buffer that serves sequential reads:
	// 256 KiB.
	DefaultReadAheadBytes = 256 << 10
)

const (
	maxAttempts  = 8 // sends per request, retries included
	maxAuthRound = 4 // 401 round trips per request
	backoffBase  = 100 * time.Millisecond
	backoffMax   = 5 * time.Second
)

// Config builds a [Client]. Zero values mean the defaults noted on each field.
type Config struct {
	// TLSConfig is used for https. Default nil: system roots, TLS 1.2 or
	// newer. A TLSConfig without a MinVersion gets TLS 1.2.
	TLSConfig *tls.Config

	// Trust, if set, lets https accept a server whose certificate fails
	// normal verification but is pinned or approved by a trust provider.
	// Ignored when TLSConfig skips verification. Default nil: no exceptions.
	Trust *Trust

	// Address, if valid, is the address the transport connects to for
	// requests to Origin's host, on whatever port the request names, in
	// place of resolving the host. So a redirect from http://nas.local/ to
	// https://nas.local/ still connects to Address, on port 443. The request
	// URL, the Host header, the TLS server name and the certificate name
	// check keep using Origin's host. Requests to any other host, such as a
	// cross-host redirect, resolve normally. A request sent through a proxy connects to the proxy, which
	// is not Origin, so Address does not apply to it and the proxy resolves
	// the host itself. Ignored when Transport is set. Default invalid.
	Address netip.Addr

	// Origin is the URL being opened. It names the host and port Address
	// stands for. Ignored without Address.
	Origin *url.URL

	// Proxy chooses a proxy per request. Default [http.ProxyFromEnvironment].
	Proxy func(*http.Request) (*url.URL, error)

	// Transport replaces the transport built from the fields below, which
	// are then ignored (except the limits and timers implemented by the
	// Client itself). Default nil.
	Transport http.RoundTripper

	// DialTimeout bounds connection setup. Default 10s.
	DialTimeout time.Duration

	// TLSHandshakeTimeout bounds the TLS handshake. Default 10s.
	TLSHandshakeTimeout time.Duration

	// ResponseHeaderTimeout bounds the wait for response headers. Default 30s.
	ResponseHeaderTimeout time.Duration

	// StallTimeout fails a response body, with [ErrStalled], that delivers
	// fewer than 64 KiB in this much read time: a server that stops sending,
	// or one that sends a byte at a time. Only time spent inside Read
	// counts, so a body the caller isn't reading doesn't time out. Default
	// 30s; negative disables it.
	StallTimeout time.Duration

	// RetryTimeout is the total budget for retries of one request. Default
	// 1m; negative disables retries.
	RetryTimeout time.Duration

	// MaxConnsPerHost caps connections per host. Default 8.
	MaxConnsPerHost int

	// MaxInFlight caps concurrent requests, from the call to Do until the
	// response headers arrive. Default 16.
	MaxInFlight int

	// MaxRedirects caps the redirects followed per request. Default 5;
	// negative follows none.
	MaxRedirects int

	// AllowCrossOrigin follows redirects to another host. No credentials
	// are sent to it. Default false.
	AllowCrossOrigin bool

	// CheckRedirect, if set, decides which redirect targets to follow in
	// place of the origin rule and AllowCrossOrigin. It runs after the
	// scheme checks (http or https only, no downgrade). An error refuses
	// the redirect; the request fails with an error that wraps both it and
	// [ErrRedirect]. Credentials still go only to the original origin.
	CheckRedirect func(from, to *url.URL) error

	// UserAgent is sent on requests that have none. Default "github.com/BeatGlow/fs".
	UserAgent string

	// Auth handles 401 challenges. Nil: no authentication; a 401 is
	// returned to the caller.
	Auth *Auth

	// Logger receives retry and redirect messages at Debug. The nil Logger
	// logs nothing. URLs in messages are redacted and credentials never
	// appear.
	Logger logx.Logger
}

// Client sends HTTP requests with the policy described in [Config]. It is safe
// for concurrent use.
type Client struct {
	rt           http.RoundTripper
	sem          chan struct{}
	auth         *authState
	log          logx.Logger
	stall        time.Duration
	retryBudget  time.Duration // zero: retries disabled
	maxRedirects int
	crossOrigin  bool
	checkTarget  func(from, to *url.URL) error
	userAgent    string
	state        atomic.Pointer[statex.Reporter]
}

// New returns a [Client] for cfg.
func New(cfg Config) (*Client, error) {
	c := &Client{
		rt:           cfg.Transport,
		stall:        orDefault(cfg.StallTimeout, defaults.StallTimeout),
		retryBudget:  orDefault(cfg.RetryTimeout, defaults.RetryTimeout),
		maxRedirects: orDefaultInt(cfg.MaxRedirects, DefaultMaxRedirects),
		crossOrigin:  cfg.AllowCrossOrigin,
		checkTarget:  cfg.CheckRedirect,
		userAgent:    cfg.UserAgent,
		log:          cfg.Logger,
	}
	if c.userAgent == "" {
		c.userAgent = defaults.UserAgent
	}
	c.sem = make(chan struct{}, max(orDefaultInt(cfg.MaxInFlight, DefaultMaxInFlight), 1))
	if cfg.Auth != nil {
		c.auth = newAuthState(cfg.Auth)
	}
	if c.rt == nil {
		c.rt = newTransport(cfg)
	}
	return c, nil
}

// orDefault returns def for zero, and 0 for a negative d ("disabled").
func orDefault(d, def time.Duration) time.Duration {
	switch {
	case d == 0:
		return def
	case d < 0:
		return 0
	}
	return d
}

// orDefaultInt returns def for zero and -1 stays negative.
func orDefaultInt(n, def int) int {
	if n == 0 {
		return def
	}
	return n
}

func newTransport(cfg Config) *http.Transport {
	dialer := &net.Dialer{Timeout: orDefault(cfg.DialTimeout, defaults.DialTimeout), KeepAlive: 30 * time.Second}
	return transportWith(cfg, dialer.DialContext)
}

// transportWith builds the transport of newTransport on dial, which sees
// the address after Config.Address has been applied.
func transportWith(cfg Config, dial func(ctx context.Context, network, address string) (net.Conn, error)) *http.Transport {
	tlsCfg := cfg.TLSConfig.Clone()
	if tlsCfg == nil {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	cfg.Trust.Install(tlsCfg)
	proxy := cfg.Proxy
	if proxy == nil {
		proxy = http.ProxyFromEnvironment
	}
	conns := orDefaultInt(cfg.MaxConnsPerHost, DefaultMaxConnsPerHost)
	return &http.Transport{
		Proxy:                 proxy,
		DialContext:           pinnedDial(dial, cfg.Address, cfg.Origin),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   orDefault(cfg.TLSHandshakeTimeout, defaults.TLSHandshakeTimeout),
		ResponseHeaderTimeout: orDefault(cfg.ResponseHeaderTimeout, defaults.CallTimeout),
		MaxConnsPerHost:       conns,
		MaxIdleConnsPerHost:   conns,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
		// Offsets in range requests address file bytes, so never let the
		// transport negotiate a content coding on its own.
		DisableCompression: true,
	}
}

// pinnedDial returns dial, except that a connection to the host of origin,
// on any port, goes to addr on the port that was asked for. Everything else
// is dialed as asked.
func pinnedDial(dial func(ctx context.Context, network, address string) (net.Conn, error), addr netip.Addr, origin *url.URL) func(ctx context.Context, network, address string) (net.Conn, error) {
	if !addr.IsValid() || origin == nil {
		return dial
	}
	host, _ := hostPort(origin)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		h, p, err := net.SplitHostPort(address)
		if err == nil && strings.EqualFold(h, host) {
			address = net.JoinHostPort(addr.String(), p)
		}
		return dial(ctx, network, address)
	}
}

// CloseIdleConnections closes idle connections of the underlying transport.
func (c *Client) CloseIdleConnections() {
	if t, ok := c.rt.(interface{ CloseIdleConnections() }); ok {
		t.CloseIdleConnections()
	}
}

// Do sends req and returns the final response. It follows redirects itself,
// keeping the method and body on 301, 302, 307 and 308 and switching to GET
// on 303 for GET (HEAD stays HEAD; a 303 for another method is returned as
// is). It
// retries idempotent methods after a connection reset before the response
// headers and after 429, 502, 503 and 504, honouring Retry-After within the
// retry budget. It answers 401 challenges when Config.Auth is set. A request
// with a body needs GetBody, which Do uses for every send; Do closes
// req.Body. The caller closes the response body.
//
// A non-2xx status is not an error; see [StatusError].
func (c *Client) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	hasBody := req.Body != nil && req.Body != http.NoBody
	if hasBody {
		_ = req.Body.Close()
		if req.GetBody == nil {
			return nil, errors.New("httpx: request with a body needs GetBody")
		}
	}
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	rctx, cancel := context.WithCancel(ctx)
	resp, err := c.run(rctx, req, hasBody)
	<-c.sem
	c.observe(ctx, resp, err)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &stallBody{rc: resp.Body, cancel: cancel, d: c.stall}
	return resp, nil
}

// SetState makes the client report the outcome of every call to [Client.Do]
// to r, as [statex.Reporter.Observe] maps it: an answer of any status is
// [fs.StateConnected], except a 401 that is returned to the caller, which is
// [fs.StateAuthRequired]; a failure to reach the server, a timeout, a
// refused login and an untrusted certificate give the matching state. A call
// reports once, with its final outcome: the retries, redirects and
// authentication rounds inside one Do are not reported separately. A call
// whose context ended reports nothing. SetState(nil) stops reporting. It is
// safe for concurrent use.
//
// The owner of the file system sets it once the open has succeeded, so the
// requests of the open are judged by the open itself.
func (c *Client) SetState(r *statex.Reporter) { c.state.Store(r) }

// observe reports the outcome of one Do. resp is nil when err is not.
func (c *Client) observe(ctx context.Context, resp *http.Response, err error) {
	r := c.state.Load()
	if r == nil {
		return
	}
	switch {
	case err != nil:
		r.Observe(ctx, err)
	case resp.StatusCode == http.StatusUnauthorized:
		r.Observe(ctx, StatusError(resp))
	default:
		r.Observe(ctx, nil)
	}
}

// observeCut reports a response body that failed after its headers arrived.
// The server answered the request but stopped delivering, which Do could not
// see, so the connection counts as unreachable unless ctx has ended.
func (c *Client) observeCut(ctx context.Context, err error) {
	r := c.state.Load()
	if r == nil || ctx != nil && ctx.Err() != nil {
		return
	}
	r.Set(fs.StateUnreachable, err)
}

// FailState returns the state that a failed open with err leaves the file
// system in. An error that fits no class, and one that only shows the server
// answered, still means the open failed, so both give
// [fs.StateUnreachable].
func FailState(err error) fs.State {
	if s, ok := statex.StateOf(err); ok && s != fs.StateConnected {
		return s
	}
	return fs.StateUnreachable
}

// Ping sends one request with method to u, discards the body and returns
// the outcome. It goes through [Client.Do], so credentials, redirects and
// trust apply. The whole call, retries included, is bounded by timeout (when
// positive) and ctx. Any HTTP status counts as the server answering and
// returns nil, except a 401 that authentication did not resolve, which
// returns an error that matches [fs.ErrAuth]. A timeout is reported to the
// state reporter as unreachable, though the call's own context has ended by
// then. ctx may be nil.
func (c *Client) Ping(ctx context.Context, method string, u *url.URL, timeout time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cctx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	resp, err := c.Do(cctx, &http.Request{Method: method, URL: u, Host: u.Host, Header: http.Header{}})
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == http.StatusUnauthorized {
			err = StatusError(resp)
		}
	}
	if err != nil {
		// Do skips a call whose context ended, and ours may have ended
		// because the server did not answer in time. Observe judges the
		// outcome against the caller's context instead.
		if r := c.state.Load(); r != nil {
			r.Observe(ctx, err)
		}
	}
	return err
}

func (c *Client) run(ctx context.Context, req *http.Request, hasBody bool) (*http.Response, error) {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	var deadline time.Time
	if c.retryBudget > 0 {
		deadline = time.Now().Add(c.retryBudget)
	}
	hint := ""
	if req.URL.User != nil {
		hint = req.URL.User.Username()
	}
	u := stripUser(req.URL)
	hdr := req.Header.Clone()
	if hdr == nil {
		hdr = http.Header{}
	}
	if hdr.Get("User-Agent") == "" {
		hdr.Set("User-Agent", c.userAgent)
	}
	st := &sendState{ctx: ctx, orig: req, hint: hint, deadline: deadline, withBody: hasBody}
	for hops := 0; ; hops++ {
		st.method, st.u, st.hdr = method, u, hdr
		resp, err := c.send(st)
		if err != nil {
			return nil, err
		}
		next, status := redirectTarget(resp, method, u)
		if next == nil {
			return resp, nil
		}
		_ = resp.Body.Close()
		if hops >= c.maxRedirects {
			return nil, fmt.Errorf("%w: more than %d redirects from %s", ErrRedirect, max(c.maxRedirects, 0), logx.URL(u))
		}
		if err := c.checkRedirect(u, next); err != nil {
			return nil, err
		}
		if !sameOrigin(u, next) && !sameHostUpgrade(u, next) {
			st.noAuth = true
			hdr.Del("Authorization")
		}
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug(ctx, "httpx: redirect", slog.Int(logx.KeyStatus, status), slog.String("from", logx.URL(u)), slog.String("to", logx.URL(next)))
		}
		if status == http.StatusSeeOther {
			// RFC 9110 §15.4.4: a 303 turns the follow-up into GET, except
			// that HEAD stays HEAD so the caller still gets no body.
			if method != http.MethodHead {
				method = http.MethodGet
			}
			st.withBody = false
		}
		u = next
	}
}

// redirectTarget returns the URL resp redirects to, or nil when resp is not
// a redirect this client follows.
func redirectTarget(resp *http.Response, method string, from *url.URL) (*url.URL, int) {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	case http.StatusSeeOther:
		if method != http.MethodGet && method != http.MethodHead {
			return nil, 0
		}
	default:
		return nil, 0
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return nil, 0
	}
	next, err := from.Parse(loc)
	if err != nil {
		// Reported by the caller as a refused redirect would lose the
		// reason, so keep the response: the caller sees the 3xx status.
		return nil, 0
	}
	return stripUser(next), resp.StatusCode
}

func (c *Client) checkRedirect(from, to *url.URL) error {
	if to.Scheme != "http" && to.Scheme != "https" {
		return fmt.Errorf("%w: scheme %q", ErrRedirect, to.Scheme)
	}
	if from.Scheme == "https" && to.Scheme == "http" {
		return fmt.Errorf("%w: downgrade from https to http (%s)", ErrRedirect, logx.URL(from))
	}
	if c.checkTarget != nil {
		if err := c.checkTarget(from, to); err != nil {
			return fmt.Errorf("%w: %w", ErrRedirect, err)
		}
		return nil
	}
	if sameOrigin(from, to) || sameHostUpgrade(from, to) || c.crossOrigin {
		return nil
	}
	return fmt.Errorf("%w: cross-origin target %s", ErrRedirect, logx.URL(to))
}

func stripUser(u *url.URL) *url.URL {
	c := *u
	c.User = nil
	c.Fragment, c.RawFragment = "", ""
	return &c
}

func defaultPort(scheme string) string {
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

func hostPort(u *url.URL) (host, port string) {
	port = u.Port()
	if port == "" {
		port = defaultPort(u.Scheme)
	}
	return strings.ToLower(u.Hostname()), port
}

// originKey identifies an origin: scheme, host and port.
func originKey(u *url.URL) string {
	h, p := hostPort(u)
	return u.Scheme + "://" + net.JoinHostPort(h, p)
}

func sameOrigin(a, b *url.URL) bool { return originKey(a) == originKey(b) }

// sameHostUpgrade reports an http to https move on the same host name, which
// servers commonly send. It is not a downgrade, so it is allowed without
// Config.AllowCrossOrigin; credentials are looked up for the new origin.
//
// The ports must be the default pair (80 to 443) or equal. Another service
// on the same host, say http://host:8080 to https://host:8443, is another
// origin: it may belong to someone else and must not get credentials.
func sameHostUpgrade(from, to *url.URL) bool {
	fh, fp := hostPort(from)
	th, tp := hostPort(to)
	if from.Scheme != "http" || to.Scheme != "https" || fh != th {
		return false
	}
	return (fp == "80" && tp == "443") || fp == tp
}

// sendState is what stays fixed across the sends of one request hop.
type sendState struct {
	ctx      context.Context
	orig     *http.Request
	method   string
	u        *url.URL
	hdr      http.Header
	hint     string
	deadline time.Time
	withBody bool
	noAuth   bool
}

// newRequest builds the request for one send. The request gets its own copy
// of the headers only when ownHeader is set, because only the auth layer
// writes to them after this point.
func (c *Client) newRequest(st *sendState, ownHeader bool) (*http.Request, error) {
	hdr := st.hdr
	if ownHeader {
		hdr = hdr.Clone()
	}
	r := &http.Request{
		Method:     st.method,
		URL:        st.u,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     hdr,
		Host:       st.u.Host,
	}
	r = r.WithContext(st.ctx)
	if st.withBody {
		b, err := st.orig.GetBody()
		if err != nil {
			return nil, fmt.Errorf("httpx: request body: %w", err)
		}
		r.Body = b
		r.ContentLength = st.orig.ContentLength
		r.GetBody = st.orig.GetBody
	}
	return r, nil
}

// send performs one request hop: it adds credentials, answers 401
// challenges and retries transient failures. A redirect response is
// returned as is.
func (c *Client) send(st *sendState) (*http.Response, error) {
	authOn := c.auth != nil && !st.noAuth
	origin := ""
	if authOn {
		origin = originKey(st.u)
	}
	var forced *session
	tries, authRounds := 0, 0
	for {
		r, err := c.newRequest(st, authOn)
		if err != nil {
			return nil, err
		}
		var used *session
		if authOn {
			if forced != nil {
				used = c.auth.use(forced, r)
			} else {
				used = c.auth.apply(origin, r)
			}
		}
		resp, err := c.rt.RoundTrip(r)
		if err != nil {
			if st.ctx.Err() != nil {
				return nil, fmt.Errorf("%s %s: %w", st.method, logx.URL(st.u), context.Cause(st.ctx))
			}
			if c.retryableError(st, err, tries) {
				if werr := c.backoff(st, tries, 0, err.Error()); werr != nil {
					return nil, werr
				}
				tries++
				continue
			}
			return nil, fmt.Errorf("%s %s: %w", st.method, logx.URL(st.u), err)
		}
		if resp.StatusCode == http.StatusUnauthorized && authOn {
			if used != nil {
				c.auth.rejected(st.ctx, used, resp.Header)
			}
			if authRounds >= maxAuthRound {
				_ = resp.Body.Close()
				return nil, fmt.Errorf("%w: %s %s", ErrAuthFailed, st.method, logx.URL(st.u))
			}
			next, aerr := c.auth.respond(st.ctx, origin, r, st.hint, resp.Header, used)
			_ = resp.Body.Close()
			if aerr != nil {
				return nil, fmt.Errorf("%s %s: %w", st.method, logx.URL(st.u), aerr)
			}
			forced = next
			authRounds++
			continue
		}
		if used != nil && resp.StatusCode != http.StatusUnauthorized {
			c.auth.report(st.ctx, used, true)
			c.auth.confirm(origin, used, resp.StatusCode/100 == 2)
		}
		if delay, ok := c.retryableStatus(st, resp, tries); ok {
			_ = resp.Body.Close()
			if werr := c.backoff(st, tries, delay, resp.Status); werr != nil {
				return nil, werr
			}
			tries++
			continue
		}
		return resp, nil
	}
}

func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, "PROPFIND", "REPORT":
		return true
	}
	return false
}

func (c *Client) retryAllowed(st *sendState, tries int) bool {
	return !st.deadline.IsZero() && tries+1 < maxAttempts && idempotent(st.method) && time.Now().Before(st.deadline)
}

// retryableError reports whether err looks like a connection reset before
// response headers.
func (c *Client) retryableError(st *sendState, err error, tries int) bool {
	if !c.retryAllowed(st, tries) {
		return false
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED)
}

// retryableStatus reports whether resp asks for a retry and how long to wait
// first (zero: use the backoff). A Retry-After beyond the budget is not
// retried.
func (c *Client) retryableStatus(st *sendState, resp *http.Response, tries int) (time.Duration, bool) {
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		return 0, false
	}
	if !c.retryAllowed(st, tries) {
		return 0, false
	}
	d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
	if ok && time.Now().Add(d).After(st.deadline) {
		return 0, false
	}
	return d, true
}

// parseRetryAfter parses delay-seconds or an HTTP-date (RFC 9110 §10.2.3).
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := parseNonNegative(v); err == nil {
		if secs > int64(24*time.Hour/time.Second) {
			secs = int64(24 * time.Hour / time.Second)
		}
		return time.Duration(secs) * time.Second, true
	}
	t, err := ParseHTTPDate(v)
	if err != nil {
		return 0, false
	}
	return max(t.Sub(now), 0), true
}

// backoff waits before retry number tries+1: delay when positive, else an
// exponential backoff with jitter. It fails when ctx ends first.
func (c *Client) backoff(st *sendState, tries int, delay time.Duration, why string) error {
	if delay <= 0 {
		d := min(backoffBase<<uint(min(tries, 10)), backoffMax)
		delay = d/2 + rand.N(d/2+1) //nolint:gosec // jitter, not a secret
		if rem := time.Until(st.deadline); delay > rem {
			delay = max(rem, 0)
		}
	}
	if c.log.Enabled(st.ctx, slog.LevelDebug) {
		c.log.Debug(st.ctx, "httpx: retry", slog.String(logx.KeyURL, logx.URL(st.u)), slog.Duration("after", delay), slog.String("why", why), slog.Int(logx.KeyAttempt, tries+1))
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-st.ctx.Done():
		return fmt.Errorf("%s %s: %w", st.method, logx.URL(st.u), context.Cause(st.ctx))
	}
}

// stallMinBytes is how much a response body must deliver per StallTimeout of
// read time. 64 KiB per 30s (the default) is about 2 KiB/s, far below what
// any home network delivers, but it stops a server that sends one byte just
// before each timeout from holding a read open for days.
const stallMinBytes = 64 << 10

// stallBody fails a body that delivers fewer than stallMinBytes in d of read
// time, by cancelling the request. Only time spent inside Read counts, so a
// body the caller isn't reading (a paused player) never stalls.
type stallBody struct {
	rc      io.ReadCloser
	cancel  context.CancelFunc
	d       time.Duration
	stalled atomic.Bool
	timer   *time.Timer   // one timer, re-armed for each Read
	spent   time.Duration // read time in the current window
	got     int           // bytes received in the current window
}

func (s *stallBody) Read(p []byte) (int, error) {
	if s.d <= 0 {
		return s.rc.Read(p)
	}
	left := s.d - s.spent
	if left <= 0 {
		s.stalled.Store(true)
		s.cancel()
		return 0, fmt.Errorf("%w: under %d bytes in %v", ErrStalled, stallMinBytes, s.d)
	}
	if s.timer == nil {
		s.timer = time.AfterFunc(left, func() {
			s.stalled.Store(true)
			s.cancel()
		})
	} else {
		s.timer.Reset(left)
	}
	start := time.Now()
	n, err := s.rc.Read(p)
	s.timer.Stop()
	s.spent += time.Since(start)
	if s.got += n; s.got >= stallMinBytes {
		s.spent, s.got = 0, 0
	}
	if err != nil && s.stalled.Load() && !errors.Is(err, io.EOF) {
		err = fmt.Errorf("%w: under %d bytes in %v: %w", ErrStalled, stallMinBytes, s.d, err)
	}
	return n, err
}

func (s *stallBody) Close() error {
	err := s.rc.Close()
	if s.timer != nil {
		s.timer.Stop()
	}
	s.cancel()
	return err
}
