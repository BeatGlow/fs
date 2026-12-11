package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/memnet"
)

func newTestClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

// memServer serves h on an in-memory listener and returns its URL and a
// transport that dials it, for a test inside a [synctest] bubble: the bubble's
// clock can then advance while a request is in flight.
func memServer(t *testing.T, h http.Handler) (string, http.RoundTripper) {
	t.Helper()
	ln := memnet.NewListener()
	srv := httptest.NewUnstartedServer(h)
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.URL, ln.Transport()
}

func newReq(t *testing.T, method, url, body string) *http.Request {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// do sends the request and returns the status and body.
func do(t *testing.T, c *Client, req *http.Request) (int, string, error) {
	t.Helper()
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	c := newTestClient(t, Config{})
	if c.maxRedirects != 5 || c.stall != defaults.StallTimeout || c.retryBudget != defaults.RetryTimeout || cap(c.sem) != 16 || c.userAgent != "github.com/BeatGlow/fs" {
		t.Errorf("defaults: %+v", c)
	}
	tr, ok := c.rt.(*http.Transport)
	if !ok || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.MaxConnsPerHost != 8 || !tr.DisableCompression {
		t.Errorf("transport: %+v", c.rt)
	}
	c2 := newTestClient(t, Config{StallTimeout: -1, RetryTimeout: -1, MaxRedirects: -1, MaxInFlight: 3, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}})
	if c2.stall != 0 || c2.retryBudget != 0 || c2.maxRedirects != -1 || cap(c2.sem) != 3 {
		t.Errorf("overrides: %+v", c2)
	}
	if c2.rt.(*http.Transport).TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Error("explicit MinVersion not kept")
	}
}

func TestUserAgentAndHeaders(t *testing.T) {
	t.Parallel()
	var got []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Get("User-Agent"), r.Header.Get("X-Test"))
		mu.Unlock()
	}))
	defer srv.Close()
	c := newTestClient(t, Config{UserAgent: "ua/1"})
	req := newReq(t, "GET", srv.URL, "")
	req.Header.Set("X-Test", "v")
	if _, _, err := do(t, c, req); err != nil {
		t.Fatal(err)
	}
	req = newReq(t, "GET", srv.URL, "")
	req.Header.Set("User-Agent", "mine")
	if _, _, err := do(t, c, req); err != nil {
		t.Fatal(err)
	}
	if want := []string{"ua/1", "v", "mine", ""}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("headers = %q, want %q", got, want)
	}
}

func TestDoBodyNeedsGetBody(t *testing.T) {
	t.Parallel()
	c := newTestClient(t, Config{})
	req := newReq(t, "PROPFIND", "http://127.0.0.1:1/", "")
	req.Body = io.NopCloser(strings.NewReader("x"))
	if _, err := c.Do(context.Background(), req); err == nil || !strings.Contains(err.Error(), "GetBody") {
		t.Errorf("err = %v", err)
	}
}

func TestRedirects(t *testing.T) {
	t.Parallel()
	type seen struct{ method, path, body string }
	tests := []struct {
		name       string
		status     int
		method     string
		body       string
		wantMethod string
		wantBody   string
	}{
		{"301 PROPFIND", 301, "PROPFIND", "<x/>", "PROPFIND", "<x/>"},
		{"302 PROPFIND", 302, "PROPFIND", "<x/>", "PROPFIND", "<x/>"},
		{"307 REPORT", 307, "REPORT", "<r/>", "REPORT", "<r/>"},
		{"308 PROPFIND", 308, "PROPFIND", "<x/>", "PROPFIND", "<x/>"},
		{"303 GET", 303, "GET", "", "GET", ""},
		{"303 HEAD", 303, "HEAD", "", "HEAD", ""},
		{"301 GET", 301, "GET", "", "GET", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var last seen
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/old" {
					w.Header().Set("Location", "/new/dir/")
					w.WriteHeader(tc.status)
					return
				}
				b, _ := io.ReadAll(r.Body)
				last = seen{r.Method, r.URL.Path, string(b)}
			}))
			defer srv.Close()
			c := newTestClient(t, Config{})
			status, _, err := do(t, c, newReq(t, tc.method, srv.URL+"/old", tc.body))
			if err != nil || status != 200 {
				t.Fatalf("status %d, err %v", status, err)
			}
			if last.method != tc.wantMethod || last.body != tc.wantBody || last.path != "/new/dir/" {
				t.Errorf("final request = %+v", last)
			}
		})
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, method string
		status       int
		location     string
	}{
		{"303 PROPFIND", "PROPFIND", 303, "/x"},
		{"no location", "GET", 302, ""},
		{"300", "GET", 300, "/x"},
		{"304", "GET", 304, "/x"},
		{"bad location", "GET", 302, "http://[::1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			c := newTestClient(t, Config{})
			status, _, err := do(t, c, newReq(t, tc.method, srv.URL, ""))
			if err != nil || status != tc.status {
				t.Errorf("status %d, err %v; want %d", status, err, tc.status)
			}
		})
	}
}

func TestRedirectLimits(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/ftp":
			w.Header().Set("Location", "ftp://example.com/x")
			w.WriteHeader(302)
		default:
			var n int
			_, _ = fmt.Sscanf(r.URL.Path, "/chain/%d", &n)
			if n == 0 {
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/chain/%d", n-1), http.StatusFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, Config{MaxRedirects: 3})
	tests := []struct {
		path string
		ok   bool
	}{
		{"/chain/3", true},
		{"/chain/4", false},
		{"/loop", false},
		{"/ftp", false},
	}
	for _, tc := range tests {
		_, _, err := do(t, c, newReq(t, "GET", srv.URL+tc.path, ""))
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrRedirect)) {
			t.Errorf("%s: err = %v", tc.path, err)
		}
	}
	if n := hits.Load(); n > 4+4+4+1 {
		t.Errorf("loop was followed %d times", n)
	}
	none := newTestClient(t, Config{MaxRedirects: -1})
	if _, _, err := do(t, none, newReq(t, "GET", srv.URL+"/chain/1", "")); !errors.Is(err, ErrRedirect) {
		t.Errorf("MaxRedirects<0: err = %v", err)
	}
}

func TestCrossOriginRedirect(t *testing.T) {
	t.Parallel()
	var gotAuth atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") == "" && r.URL.Path == "/auth" {
			w.Header().Set("WWW-Authenticate", `Basic realm="o"`)
			w.WriteHeader(401)
		}
	}))
	defer other.Close()
	// 127.0.0.1 and localhost are different hosts to the redirect policy.
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="h"`)
			w.WriteHeader(401)
			return
		}
		http.Redirect(w, r, otherURL+r.URL.Path, http.StatusFound) //nolint:gosec // test server
	}))
	defer home.Close()
	auth := &Auth{Credentials: staticCreds("u", "p"), AllowInsecureAuth: true}

	refuse := newTestClient(t, Config{Auth: auth})
	if _, _, err := do(t, refuse, newReq(t, "GET", home.URL+"/x", "")); !errors.Is(err, ErrRedirect) {
		t.Errorf("default policy: err = %v", err)
	}

	allow := newTestClient(t, Config{Auth: auth, AllowCrossOrigin: true})
	status, _, err := do(t, allow, newReq(t, "GET", home.URL+"/x", ""))
	if err != nil || status != 200 {
		t.Fatalf("allowed: status %d, err %v", status, err)
	}
	if v, _ := gotAuth.Load().(string); v != "" {
		t.Errorf("credentials sent cross-origin: %q", v)
	}
	// A 401 from the foreign origin is not answered either.
	status, _, err = do(t, allow, newReq(t, "GET", home.URL+"/auth", ""))
	if err != nil || status != 401 {
		t.Errorf("foreign 401: status %d, err %v", status, err)
	}
}

func TestRedirectDowngradeRefused(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer secure.Close()
	c := newTestClient(t, Config{TLSConfig: tlsFor(secure), AllowCrossOrigin: true})
	if _, _, err := do(t, c, newReq(t, "GET", secure.URL, "")); !errors.Is(err, ErrRedirect) || !strings.Contains(err.Error(), "downgrade") {
		t.Errorf("err = %v", err)
	}
}

// TestSameHostUpgradePorts is the L7 regression: only the default port pair
// or equal ports make an http to https move the same origin.
func TestSameHostUpgradePorts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"http://h/", "https://h/", true},
		{"http://h:80/", "https://h:443/", true},
		{"http://H/", "https://h/x", true},
		{"http://h:8080/", "https://h:8080/", true},
		{"http://h:8080/", "https://h/", false},
		{"http://h:8080/", "https://h:8443/", false},
		{"http://h/", "https://h:8443/", false},
		{"http://h:443/", "https://h:443/", true},
		{"http://h/", "https://other/", false},
		{"https://h/", "https://h/", false},
	} {
		if got := sameHostUpgrade(mustURL(t, tc.from), mustURL(t, tc.to)); got != tc.want {
			t.Errorf("sameHostUpgrade(%s, %s) = %v, want %v", tc.from, tc.to, got, tc.want)
		}
	}
	c := newTestClient(t, Config{})
	err := c.checkRedirect(mustURL(t, "http://h:8080/"), mustURL(t, "https://h:8443/"))
	if !errors.Is(err, ErrRedirect) || !strings.Contains(err.Error(), "cross-origin") {
		t.Errorf("checkRedirect 8080 to 8443 = %v, want a cross-origin refusal", err)
	}
	if err := c.checkRedirect(mustURL(t, "http://h/"), mustURL(t, "https://h/")); err != nil {
		t.Errorf("checkRedirect 80 to 443 = %v", err)
	}
}

// TestCheckRedirectHook checks that Config.CheckRedirect replaces the
// origin rule but not the scheme checks, and that its error is kept.
func TestCheckRedirectHook(t *testing.T) {
	t.Parallel()
	errPolicy := errors.New("policy")
	c := newTestClient(t, Config{CheckRedirect: func(_, to *url.URL) error {
		if to.Hostname() != "h" {
			return errPolicy
		}
		return nil
	}})
	tests := []struct {
		name, from, to string
		want           error // nil: followed
	}{
		{name: "other port", from: "http://h:8080/", to: "http://h:9090/"},
		{name: "other host", from: "http://h/", to: "http://other/", want: errPolicy},
		{name: "bad scheme", from: "http://h/", to: "ftp://h/", want: ErrRedirect},
		{name: "downgrade", from: "https://h/", to: "http://h/", want: ErrRedirect},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := c.checkRedirect(mustURL(t, tt.from), mustURL(t, tt.to))
			if tt.want == nil {
				if err != nil {
					t.Errorf("checkRedirect = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tt.want) || !errors.Is(err, ErrRedirect) {
				t.Errorf("checkRedirect = %v, want %v wrapped in ErrRedirect", err, tt.want)
			}
		})
	}
}

// TestRedirectUpgradeOtherPort: the test servers listen on unrelated random
// ports, so an http to https redirect between them is cross-origin.
func TestRedirectUpgradeOtherPort(t *testing.T) {
	t.Parallel()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "secure") }))
	defer secure.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secure.URL, http.StatusMovedPermanently)
	}))
	defer plain.Close()
	c := newTestClient(t, Config{TLSConfig: tlsFor(secure)})
	if _, _, err := do(t, c, newReq(t, "GET", plain.URL, "")); !errors.Is(err, ErrRedirect) {
		t.Errorf("err = %v, want ErrRedirect", err)
	}
	c = newTestClient(t, Config{TLSConfig: tlsFor(secure), AllowCrossOrigin: true})
	if _, body, err := do(t, c, newReq(t, "GET", plain.URL, "")); err != nil || body != "secure" {
		t.Errorf("with AllowCrossOrigin: body %q, err %v", body, err)
	}
}

func tlsFor(s *httptest.Server) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return &tls.Config{RootCAs: pool}
}

func TestRetryStatus(t *testing.T) {
	t.Parallel()
	past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
	tests := []struct {
		name       string
		method     string
		failures   int
		failStatus int
		retryAfter string
		cfg        Config
		wantStatus int
		wantHits   int32
	}{
		{"429 seconds", "GET", 2, 429, "0", Config{}, 200, 3},
		{"503 http-date", "GET", 1, 503, past, Config{}, 200, 2},
		{"502 backoff", "PROPFIND", 1, 502, "", Config{}, 200, 2},
		{"504", "HEAD", 1, 504, "0", Config{}, 200, 2},
		{"retry-after beyond budget", "GET", 5, 503, "3600", Config{RetryTimeout: time.Second}, 503, 1},
		{"retries disabled", "GET", 5, 503, "0", Config{RetryTimeout: -1}, 503, 1},
		{"POST not retried", "POST", 5, 503, "0", Config{}, 503, 1},
		{"500 not retried", "GET", 5, 500, "0", Config{}, 500, 1},
		{"garbage retry-after", "GET", 1, 503, "soon", Config{}, 200, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if int(hits.Add(1)) <= tc.failures {
					if tc.retryAfter != "" {
						w.Header().Set("Retry-After", tc.retryAfter)
					}
					w.WriteHeader(tc.failStatus)
				}
			}))
			defer srv.Close()
			c := newTestClient(t, tc.cfg)
			var body string
			if tc.method == "POST" || tc.method == "PROPFIND" {
				body = "<x/>"
			}
			status, _, err := do(t, c, newReq(t, tc.method, srv.URL, body))
			if err != nil || status != tc.wantStatus || hits.Load() != tc.wantHits {
				t.Errorf("status %d (want %d), hits %d (want %d), err %v", status, tc.wantStatus, hits.Load(), tc.wantHits, err)
			}
		})
	}
}

func TestRetryResetBeforeHeaders(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) <= 2 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	c := newTestClient(t, Config{})
	status, body, err := do(t, c, newReq(t, "GET", srv.URL, ""))
	if err != nil || status != 200 || body != "ok" || hits.Load() != 3 {
		t.Errorf("status %d, body %q, hits %d, err %v", status, body, hits.Load(), err)
	}

	// Non-idempotent methods are not retried after a reset.
	hits.Store(0)
	if _, _, err := do(t, c, newReq(t, "POST", srv.URL, "x")); err == nil || hits.Load() != 1 {
		t.Errorf("POST: hits %d, err %v", hits.Load(), err)
	}
}

func TestRetryGivesUp(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(503)
	}))
	defer srv.Close()
	c := newTestClient(t, Config{})
	status, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
	if err != nil || status != 503 || hits.Load() != maxAttempts {
		t.Errorf("status %d, hits %d (want %d), err %v", status, hits.Load(), maxAttempts, err)
	}
}

func TestRetryBodyReplayed(t *testing.T) {
	t.Parallel()
	var bodies []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		n := len(bodies)
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, Config{})
	if _, _, err := do(t, c, newReq(t, "PROPFIND", srv.URL, "<x/>")); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || bodies[0] != "<x/>" || bodies[1] != "<x/>" {
		t.Errorf("bodies = %q", bodies)
	}
}

func TestParseRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"5", 5 * time.Second, true},
		{" 0 ", 0, true},
		{now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second, true},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0, true},
		{"99999999999", 24 * time.Hour, true},
		{"-5", 0, false},
		{"abc", 0, false},
		{"", 0, false},
	}
	for _, tc := range tests {
		got, ok := parseRetryAfter(tc.in, now)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseRetryAfter(%q) = %v, %v; want %v, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMaxInFlight(t *testing.T) {
	t.Parallel()
	var cur, peak atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		cur.Add(-1)
	}))
	defer srv.Close()
	c := newTestClient(t, Config{MaxInFlight: 2})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if peak.Load() > 2 {
		t.Errorf("peak concurrency %d, want <= 2", peak.Load())
	}
}

func TestMaxInFlightContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		url, rt := memServer(t, http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { <-release }))
		defer close(release)
		c := newTestClient(t, Config{MaxInFlight: 1, Transport: rt})
		go func() { _, _ = c.Do(context.Background(), newReq(t, "GET", url, "")) }()
		synctest.Wait() // the first request holds the only slot
		if len(c.sem) != 1 {
			t.Fatalf("%d slots taken, want 1", len(c.sem))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := c.Do(ctx, newReq(t, "GET", url, "")); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want deadline exceeded", err)
		}
		if d := time.Since(start); d != 30*time.Millisecond {
			t.Errorf("Do returned after %v, want 30ms", d)
		}
	})
}

func TestContextCancelDuringBackoff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		url, rt := memServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(503)
		}))
		c := newTestClient(t, Config{Transport: rt})
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := c.Do(ctx, newReq(t, "GET", url, "")); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v", err)
		}
		if d := time.Since(start); d != 50*time.Millisecond {
			t.Errorf("Do returned after %v, want 50ms: the backoff was not interrupted", d)
		}
	})
}

func TestTransportError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := srv.URL
	srv.Close()
	c := newTestClient(t, Config{RetryTimeout: -1})
	req := newReq(t, "GET", strings.Replace(addr, "http://", "http://user:secret@", 1), "")
	_, err := c.Do(context.Background(), req)
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("err = %v", err)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// stalledBody sends data, then blocks until the request context ends.
type stalledBody struct {
	ctx  context.Context
	data []byte
}

func (b *stalledBody) Read(p []byte) (int, error) {
	if len(b.data) > 0 {
		n := copy(p, b.data)
		b.data = b.data[n:]
		return n, nil
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}
func (b *stalledBody) Close() error { return nil }

func TestStallTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newTestClient(t, Config{StallTimeout: 10 * time.Second, Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: &stalledBody{ctx: r.Context(), data: []byte("abc")}, Request: r}, nil
		})})
		resp, err := c.Do(context.Background(), newReq(t, "GET", "http://example.test/", ""))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		start := time.Now()
		b, err := io.ReadAll(resp.Body)
		if !errors.Is(err, ErrStalled) || string(b) != "abc" {
			t.Errorf("read %q, err %v", b, err)
		}
		if d := time.Since(start); d != 10*time.Second {
			t.Errorf("stalled after %v, want 10s", d)
		}
	})
}

// dripBody makes chunk bytes available every delay, n times, then io.EOF.
// Reads return buffered bytes at once; a read waiting for the next chunk
// ends with the request context.
type dripBody struct {
	ctx   context.Context
	delay time.Duration
	chunk int
	n     int
	ready int
}

func (b *dripBody) Read(p []byte) (int, error) {
	if b.ready == 0 {
		if b.n == 0 {
			return 0, io.EOF
		}
		select {
		case <-time.After(b.delay):
		case <-b.ctx.Done():
			return 0, b.ctx.Err()
		}
		b.n--
		b.ready = b.chunk
	}
	k := min(len(p), b.ready)
	b.ready -= k
	return k, nil
}
func (b *dripBody) Close() error { return nil }

func TestStallMinimumRate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		chunk     int
		n         int
		wantErr   error
		wantBytes int
		wantTime  time.Duration
	}{
		{
			// One byte every 9s never waits 10s for a single read, but the
			// window of 10s read time ends with 2 bytes.
			name: "one byte per read is a stall", chunk: 1, n: 1000,
			wantErr: ErrStalled, wantBytes: 1, wantTime: 10 * time.Second,
		},
		{
			// 64 KiB every 9s clears each window before it ends.
			name: "slow but steady body completes", chunk: stallMinBytes, n: 5,
			wantErr: nil, wantBytes: 5 * stallMinBytes, wantTime: 45 * time.Second,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newTestClient(t, Config{StallTimeout: 10 * time.Second, Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
					body := &dripBody{ctx: r.Context(), delay: 9 * time.Second, chunk: tt.chunk, n: tt.n}
					return &http.Response{StatusCode: 200, Header: http.Header{}, Body: body, Request: r}, nil
				})})
				resp, err := c.Do(context.Background(), newReq(t, "GET", "http://example.test/", ""))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				start := time.Now()
				b, err := io.ReadAll(resp.Body)
				if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && err != nil) {
					t.Errorf("err = %v, want %v", err, tt.wantErr)
				}
				if len(b) != tt.wantBytes {
					t.Errorf("read %d bytes, want %d", len(b), tt.wantBytes)
				}
				if d := time.Since(start); d != tt.wantTime {
					t.Errorf("took %v, want %v", d, tt.wantTime)
				}
			})
		})
	}
}

func TestStallTimerOnlyDuringRead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newTestClient(t, Config{StallTimeout: 10 * time.Second, Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader([]byte("hello"))), Request: r}, nil
		})})
		resp, err := c.Do(context.Background(), newReq(t, "GET", "http://example.test/", ""))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		time.Sleep(time.Hour) // a paused player must not trip the timer
		b, err := io.ReadAll(resp.Body)
		if err != nil || string(b) != "hello" {
			t.Errorf("read %q, err %v", b, err)
		}
	})
}

func TestStallDisabled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newTestClient(t, Config{StallTimeout: -1, Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: &stalledBody{ctx: r.Context()}, Request: r}, nil
		})})
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		resp, err := c.Do(ctx, newReq(t, "GET", "http://example.test/", ""))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if _, err := io.ReadAll(resp.Body); errors.Is(err, ErrStalled) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want the context deadline", err)
		}
	})
}

func TestOversizedBody(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.CopyN(w, zeroReader{}, 1<<20)
	}))
	defer srv.Close()
	c := newTestClient(t, Config{})
	resp, err := c.Do(context.Background(), newReq(t, "GET", srv.URL, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.ReadAll(LimitBody(resp.Body, 1000)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v", err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestStatusErrorFromDo(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	c := newTestClient(t, Config{})
	resp, err := c.Do(context.Background(), newReq(t, "GET", srv.URL+"/nope", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	err = StatusError(resp)
	var he *Error
	if !errors.As(err, &he) || he.URL != srv.URL+"/nope" || he.Method != "GET" {
		t.Errorf("err = %#v", err)
	}
}
