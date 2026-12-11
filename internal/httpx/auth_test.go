package httpx

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
)

// staticCreds answers the same credentials on every call.
func staticCreds(user, pass string) fs.CredentialsProvider {
	return fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Username: user, Password: pass}, nil
	})
}

// basicServer accepts user:pass and counts the 401 answers it gives.
func basicServer(t *testing.T, tlsServer bool, challenges *atomic.Int32) *httptest.Server {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
		if r.Header.Get("Authorization") != want {
			challenges.Add(1)
			w.Header().Set("WWW-Authenticate", `Basic realm="files"`)
			w.WriteHeader(401)
			return
		}
		_, _ = fmt.Fprint(w, "secret")
	})
	var s *httptest.Server
	if tlsServer {
		s = httptest.NewTLSServer(h)
	} else {
		s = httptest.NewServer(h)
	}
	t.Cleanup(s.Close)
	return s
}

func TestBasicOverTLSPreemptive(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, true, &ch)
	var calls atomic.Int32
	prov := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		calls.Add(1)
		if req.URL == nil || req.URL.Scheme != "webdavs" || req.Name != "nas" || req.Realm != "files" || req.Attempt != 1 || req.URL.User.Username() != "hint" || func() bool { _, ok := req.URL.User.Password(); return ok }() || req.URL.Host == "" {
			t.Errorf("request = %+v", req)
		}
		return fs.Credentials{Username: "u", Password: "p"}, nil
	})
	c := newTestClient(t, Config{TLSConfig: tlsFor(srv), Auth: &Auth{URL: &url.URL{Scheme: "webdavs", Host: "nas.example", User: url.UserPassword("hint", "pw")}, Name: "nas", Credentials: prov}})
	url := strings.Replace(srv.URL, "https://", "https://hint@", 1)
	for i := 0; i < 3; i++ {
		status, body, err := do(t, c, newReq(t, "GET", url+"/a", ""))
		if err != nil || status != 200 || body != "secret" {
			t.Fatalf("request %d: status %d, body %q, err %v", i, status, body, err)
		}
	}
	if ch.Load() != 1 || calls.Load() != 1 {
		t.Errorf("challenges %d, provider calls %d; want 1 and 1 (preemptive after success)", ch.Load(), calls.Load())
	}
}

func TestBasicOverHTTP(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	c := newTestClient(t, Config{Auth: &Auth{Credentials: staticCreds("u", "p")}})
	_, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
	if !errors.Is(err, ErrAuthUnsupported) || !strings.Contains(err.Error(), "AllowInsecureAuth") {
		t.Errorf("err = %v, want ErrAuthUnsupported naming AllowInsecureAuth", err)
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Error("ErrAuthUnsupported should match fs.ErrPermission")
	}
	c = newTestClient(t, Config{Auth: &Auth{Credentials: staticCreds("u", "p"), AllowInsecureAuth: true}})
	if status, body, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 || body != "secret" {
		t.Errorf("insecure allowed: status %d, body %q, err %v", status, body, err)
	}
}

func TestNoAuthConfiguredPassesThrough(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	c := newTestClient(t, Config{})
	status, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
	if err != nil || status != 401 {
		t.Errorf("status %d, err %v", status, err)
	}
}

func TestCredentialAttempts(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	var attempts []int
	prov := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		attempts = append(attempts, req.Attempt)
		return fs.Credentials{Username: "u", Password: "wrong"}, nil
	})
	c := newTestClient(t, Config{Auth: &Auth{Credentials: prov, AllowInsecureAuth: true}})
	_, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
	if !errors.Is(err, ErrAuthFailed) || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("err = %v", err)
	}
	if fmt.Sprint(attempts) != "[1 2 3]" {
		t.Errorf("attempts = %v, want [1 2 3]", attempts)
	}
}

func TestCredentialsAttemptAfterSuccessResets(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	var pass atomic.Value
	pass.Store("p")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:"+pass.Load().(string)))
		if r.Header.Get("Authorization") != want {
			ch.Add(1)
			w.Header().Set("WWW-Authenticate", `Basic realm="r"`)
			w.WriteHeader(401)
		}
	}))
	defer srv.Close()
	var attempts []int
	prov := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		attempts = append(attempts, req.Attempt)
		return fs.Credentials{Username: "u", Password: req.Realm[:0] + pass.Load().(string)}, nil
	})
	c := newTestClient(t, Config{Auth: &Auth{Credentials: prov, AllowInsecureAuth: true}})
	if status, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 {
		t.Fatal(status, err)
	}
	pass.Store("q") // server password changed: the cached session is rejected
	if status, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 {
		t.Fatal(status, err)
	}
	if fmt.Sprint(attempts) != "[1 1]" {
		t.Errorf("attempts = %v, want [1 1]", attempts)
	}
}

func TestStaticCredentialsWrongPassword(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	c := newTestClient(t, Config{Auth: &Auth{Credentials: fs.StaticCredentials(fs.Credentials{Username: "u", Password: "bad"}), AllowInsecureAuth: true}})
	_, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
	if !errors.Is(err, ErrAuthFailed) || !errors.Is(err, fs.ErrNoCredentials) {
		t.Errorf("err = %v", err)
	}
	if ch.Load() != 2 {
		t.Errorf("challenges = %d, want 2 (one try, then the provider gave up)", ch.Load())
	}
}

func TestProviderErrors(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	boom := errors.New("keychain locked")
	tests := []struct {
		name string
		auth *Auth
		want error
	}{
		{"provider error", &Auth{Credentials: fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) { return fs.Credentials{}, boom }), AllowInsecureAuth: true}, boom},
		{"no provider", &Auth{AllowInsecureAuth: true}, fs.ErrNoCredentials},
	}
	for _, tc := range tests {
		c := newTestClient(t, Config{Auth: tc.auth})
		_, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
		if !errors.Is(err, ErrAuthFailed) || !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
}

func TestAuthUnsupportedListsSchemes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		headers []string
		want    string
	}{
		{"negotiate and ntlm", []string{"Negotiate", "NTLM"}, "negotiate, ntlm"},
		{"auth-int digest", []string{`Digest realm="r", nonce="n", qop="auth-int"`}, "digest"},
		{"bearer without hook", []string{`Bearer realm="r"`}, "bearer"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for _, h := range tc.headers {
					w.Header().Add("WWW-Authenticate", h)
				}
				w.WriteHeader(401)
			}))
			defer srv.Close()
			c := newTestClient(t, Config{Auth: &Auth{Credentials: staticCreds("u", "p")}})
			_, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
			if !errors.Is(err, ErrAuthUnsupported) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want mention of %q", err, tc.want)
			}
		})
	}
	// A 401 with no challenge at all.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	c := newTestClient(t, Config{Auth: &Auth{Credentials: staticCreds("u", "p")}})
	if _, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); !errors.Is(err, ErrAuthUnsupported) {
		t.Errorf("no challenge: err = %v", err)
	}
}

// digestServer verifies Digest authorization with user "Mufasa".
type digestServer struct {
	nonce    atomic.Value // current nonce
	staleAt  atomic.Int32 // request number that gets a stale challenge
	requests atomic.Int32
	mu       sync.Mutex
	ncs      []string
	uris     []string
	algs     string // algorithm advertised ("" for MD5)
	qop      string
}

func (s *digestServer) challenge(w http.ResponseWriter, stale bool) {
	if stale {
		s.nonce.Store("nonce-2")
	}
	h := fmt.Sprintf(`Digest realm="dr", nonce=%q, opaque="op", qop=%q`, s.nonce.Load(), s.qop)
	if s.algs != "" {
		h += ", algorithm=" + s.algs
	}
	if stale {
		h += ", stale=true"
	}
	w.Header().Set("WWW-Authenticate", h)
	w.WriteHeader(401)
}

func (s *digestServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := s.requests.Add(1)
	ch := parseChallenges([]string{r.Header.Get("Authorization")})
	if len(ch) != 1 || ch[0].scheme != "digest" {
		s.challenge(w, false)
		return
	}
	p := ch[0].params
	if s.staleAt.Load() == n {
		s.challenge(w, true)
		return
	}
	d, ok := digestFromChallenge(challenge{params: map[string]string{
		"realm": "dr", "nonce": p["nonce"], "opaque": "op", "qop": s.qop, "algorithm": p["algorithm"],
	}})
	var nc uint32
	_, _ = fmt.Sscanf(p["nc"], "%x", &nc)
	want := digestResponse(d, "Mufasa", "Circle of Life", r.Method, r.URL.RequestURI(), p["cnonce"], nc)
	if !ok || p["nonce"] != s.nonce.Load() || p["response"] != want || p["uri"] != r.URL.RequestURI() || p["opaque"] != "op" || p["qop"] != "auth" {
		s.challenge(w, false)
		return
	}
	s.mu.Lock()
	s.ncs = append(s.ncs, p["nc"])
	s.uris = append(s.uris, p["uri"])
	s.mu.Unlock()
	_, _ = fmt.Fprint(w, "digest ok")
}

func newDigestServer(t *testing.T, alg string) (*digestServer, *httptest.Server) {
	t.Helper()
	ds := &digestServer{algs: alg, qop: "auth, auth-int"}
	ds.nonce.Store("nonce-1")
	srv := httptest.NewServer(ds)
	t.Cleanup(srv.Close)
	return ds, srv
}

func TestDigestAuth(t *testing.T) {
	t.Parallel()
	for _, alg := range []string{"", "MD5", "SHA-256", "SHA-256-sess", "MD5-sess", "SHA-512-256"} {
		t.Run("alg="+alg, func(t *testing.T) {
			t.Parallel()
			ds, srv := newDigestServer(t, alg)
			var calls atomic.Int32
			prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
				calls.Add(1)
				return fs.Credentials{Username: "Mufasa", Password: "Circle of Life"}, nil
			})
			c := newTestClient(t, Config{Auth: &Auth{Credentials: prov}})
			for _, p := range []string{"/dir/index.html", "/a%20b/c?x=1", "/dir/index.html"} {
				status, body, err := do(t, c, newReq(t, "GET", srv.URL+p, ""))
				if err != nil || status != 200 || body != "digest ok" {
					t.Fatalf("%s: status %d, body %q, err %v", p, status, body, err)
				}
			}
			if calls.Load() != 1 {
				t.Errorf("provider calls = %d, want 1", calls.Load())
			}
			if got := strings.Join(ds.ncs, ","); got != "00000001,00000002,00000003" {
				t.Errorf("nc = %s", got)
			}
			if ds.uris[1] != "/a%20b/c?x=1" {
				t.Errorf("uri = %q, want the request target as sent", ds.uris[1])
			}
		})
	}
}

func TestDigestStale(t *testing.T) {
	t.Parallel()
	ds, srv := newDigestServer(t, "SHA-256")
	ds.staleAt.Store(3) // the third request meets an expired nonce
	var calls atomic.Int32
	prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		calls.Add(1)
		return fs.Credentials{Username: "Mufasa", Password: "Circle of Life"}, nil
	})
	c := newTestClient(t, Config{Auth: &Auth{Credentials: prov}})
	for i := 0; i < 4; i++ {
		if status, _, err := do(t, c, newReq(t, "GET", srv.URL+"/x", "")); err != nil || status != 200 {
			t.Fatalf("request %d: %d %v", i, status, err)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("provider calls = %d, want 1 (stale=true must not ask again)", calls.Load())
	}
	// nc restarts with the new nonce after the stale challenge.
	if got := strings.Join(ds.ncs, ","); got != "00000001,00000001,00000002,00000003" {
		t.Errorf("nc = %s", got)
	}
}

func TestDigestWrongPassword(t *testing.T) {
	t.Parallel()
	_, srv := newDigestServer(t, "MD5")
	c := newTestClient(t, Config{Auth: &Auth{Credentials: staticCreds("Mufasa", "nope")}})
	if _, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); !errors.Is(err, ErrAuthFailed) {
		t.Errorf("err = %v", err)
	}
}

func TestDigestPreferredOverBasic(t *testing.T) {
	t.Parallel()
	ds := &digestServer{qop: "auth"}
	ds.nonce.Store("nonce-1")
	var sawBasic atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
			sawBasic.Store(true)
		}
		if r.Header.Get("Authorization") == "" {
			w.Header().Add("WWW-Authenticate", `Basic realm="b"`)
		}
		ds.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := newTestClient(t, Config{Auth: &Auth{Credentials: staticCreds("Mufasa", "Circle of Life"), AllowInsecureAuth: true}})
	if status, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 || sawBasic.Load() {
		t.Errorf("status %d, basic used %v, err %v", status, sawBasic.Load(), err)
	}
}

func TestBearer(t *testing.T) {
	t.Parallel()
	var valid atomic.Value
	valid.Store("t1")
	var seen []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization"))
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+valid.Load().(string) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
			w.WriteHeader(401)
		}
	}))
	defer srv.Close()
	var n atomic.Int32
	hook := func(context.Context) (string, error) { return fmt.Sprintf("t%d", n.Add(1)), nil }
	c := newTestClient(t, Config{Auth: &Auth{Bearer: hook, Credentials: staticCreds("u", "p"), AllowInsecureAuth: true}})
	get := func() int {
		status, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	first, second := get(), get()
	if first != 200 || second != 200 || n.Load() != 1 {
		t.Fatalf("first token: hook calls %d", n.Load())
	}
	valid.Store("t2") // token expires: a 401 makes the client call the hook again
	if get() != 200 || n.Load() != 2 {
		t.Fatalf("refresh: hook calls %d, seen %q", n.Load(), seen)
	}
}

func TestBearerRejectedWhenFresh(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	var n atomic.Int32
	tests := []struct {
		name string
		hook func(context.Context) (string, error)
		want error
	}{
		{"rejected token", func(context.Context) (string, error) { n.Add(1); return "bad", nil }, ErrAuthFailed},
		{"hook error", func(context.Context) (string, error) { return "", errors.New("no token") }, ErrAuthFailed},
		{"empty token", func(context.Context) (string, error) { return "", nil }, ErrAuthFailed},
	}
	for _, tc := range tests {
		c := newTestClient(t, Config{Auth: &Auth{Bearer: tc.hook, AllowInsecureAuth: true}})
		if _, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
	if n.Load() != 1 {
		t.Errorf("hook calls for a rejected fresh token = %d, want 1", n.Load())
	}
}

func TestConcurrentChallengesAskOnce(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	var calls atomic.Int32
	prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		calls.Add(1)
		return fs.Credentials{Username: "u", Password: "p"}, nil
	})
	c := newTestClient(t, Config{Auth: &Auth{Credentials: prov, AllowInsecureAuth: true}})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if status, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 {
				t.Errorf("status %d, err %v", status, err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Errorf("provider calls = %d, want 1", calls.Load())
	}
}

func TestAuthKeyedPerOrigin(t *testing.T) {
	t.Parallel()
	var ch1, ch2 atomic.Int32
	a := basicServer(t, false, &ch1)
	b := basicServer(t, false, &ch2)
	var hosts []string
	prov := fs.CredentialsFunc(func(_ context.Context, r fs.CredentialRequest) (fs.Credentials, error) {
		hosts = append(hosts, r.URL.Host)
		return fs.Credentials{Username: "u", Password: "p"}, nil
	})
	c := newTestClient(t, Config{Auth: &Auth{Credentials: prov, AllowInsecureAuth: true}})
	for _, s := range []*httptest.Server{a, b, a, b} {
		if status, _, err := do(t, c, newReq(t, "GET", s.URL, "")); err != nil || status != 200 {
			t.Fatal(status, err)
		}
	}
	if len(hosts) != 2 || hosts[0] == hosts[1] {
		t.Errorf("provider hosts = %v, want one call per origin", hosts)
	}
}

func TestRedirectKeepsAuthSameOrigin(t *testing.T) {
	t.Parallel()
	var got []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.Path+" auth="+fmt.Sprint(r.Header.Get("Authorization") != ""))
		mu.Unlock()
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="r"`)
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, Config{Auth: &Auth{Credentials: staticCreds("u", "p"), AllowInsecureAuth: true}})
	if status, _, err := do(t, c, newReq(t, "PROPFIND", srv.URL+"/old", "<x/>")); err != nil || status != 200 {
		t.Fatal(status, err)
	}
	if want := "/old auth=false|/old auth=true|/new auth=true"; strings.Join(got, "|") != want {
		t.Errorf("requests = %q, want %q", strings.Join(got, "|"), want)
	}
}

// TestBearerRefusedOverPlainHTTP is the M1 regression: a Bearer token must
// not go over plain http unless AllowInsecureAuth is set.
func TestBearerRefusedOverPlainHTTP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		allow   bool
		wantErr bool
	}{
		{"refused", false, true},
		{"allowed", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var leaked atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
					leaked.Add(1)
					return
				}
				w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
				w.WriteHeader(401)
			}))
			t.Cleanup(srv.Close)
			var hooked atomic.Int32
			hook := func(context.Context) (string, error) { hooked.Add(1); return "tok", nil }
			c := newTestClient(t, Config{Auth: &Auth{Bearer: hook, AllowInsecureAuth: tc.allow}})
			resp, err := c.Do(t.Context(), newReq(t, "GET", srv.URL+"/", ""))
			if resp != nil {
				_ = resp.Body.Close()
			}
			if tc.wantErr {
				if !errors.Is(err, ErrAuthUnsupported) || !strings.Contains(err.Error(), "AllowInsecureAuth") {
					t.Fatalf("err = %v, want ErrAuthUnsupported naming AllowInsecureAuth", err)
				}
				if leaked.Load() != 0 || hooked.Load() != 0 {
					t.Errorf("token leaked %d times, hook called %d times", leaked.Load(), hooked.Load())
				}
				return
			}
			if err != nil || leaked.Load() != 1 {
				t.Fatalf("err = %v, token sends = %d, want nil and 1", err, leaked.Load())
			}
		})
	}
}

// challengeServer answers 401 with a Basic challenge for realm(n), n being
// the 1-based request number, until the request carries Authorization; then
// it answers status.
func challengeServer(t *testing.T, status int, realm func(n int) string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(challengeHandler(status, realm))
	t.Cleanup(srv.Close)
	return srv
}

// challengeHandler is the handler of [challengeServer].
func challengeHandler(status int, realm func(n int) string) http.Handler {
	var n atomic.Int32
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := int(n.Add(1))
		if r.Header.Get("Authorization") == "" || status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf("Basic realm=%q", realm(k)))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
	})
}

// TestAuthWaiterHonoursContext is the L1 regression: while one request sits in
// a slow credentials provider, a second one with a short deadline fails with
// its own context error instead of waiting for the provider.
func TestAuthWaiterHonoursContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		url, rt := memServer(t, challengeHandler(http.StatusOK, func(int) string { return "files" }))
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		prov := fs.CredentialsFunc(func(ctx context.Context, _ fs.CredentialRequest) (fs.Credentials, error) {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-ctx.Done():
			}
			return fs.Credentials{Username: "u", Password: "p"}, nil
		})
		c := newTestClient(t, Config{Transport: rt, Auth: &Auth{Credentials: prov, AllowInsecureAuth: true}})

		first := make(chan error, 1)
		go func() {
			resp, err := c.Do(context.Background(), newReq(t, "GET", url+"/a", ""))
			if resp != nil {
				_ = resp.Body.Close()
			}
			first <- err
		}()
		<-entered
		defer func() {
			close(release)
			if err := <-first; err != nil {
				t.Errorf("first request: %v", err)
			}
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		second := make(chan error, 1)
		go func() {
			resp, err := c.Do(ctx, newReq(t, "GET", url+"/b", ""))
			if resp != nil {
				_ = resp.Body.Close()
			}
			second <- err
		}()
		select {
		case err := <-second:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("second request: %v, want context.DeadlineExceeded", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("second request still waiting for the slow provider after its context expired")
		}
	})
}

// TestAuthApplyDoesNotWaitForProvider: the mutex is free while a callback
// runs, so preemptive credentials for an origin are never held up.
func TestAuthApplyDoesNotWaitForProvider(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}), make(chan struct{})
	prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		close(entered)
		<-release
		return fs.Credentials{Username: "u", Password: "p"}, nil
	})
	a := newAuthState(&Auth{Credentials: prov, AllowInsecureAuth: true})
	req := newReq(t, "GET", "http://example.test/", "")
	done := make(chan error, 1)
	go func() {
		h := http.Header{"Www-Authenticate": {`Basic realm="r"`}}
		_, err := a.respond(t.Context(), "http://example.test:80", req, "", h, nil)
		done <- err
	}()
	<-entered
	applied := make(chan struct{})
	go func() {
		a.apply("http://example.test:80", newReq(t, "GET", "http://example.test/", ""))
		close(applied)
	}()
	select {
	case <-applied:
	case <-time.After(3 * time.Second):
		t.Error("apply blocked behind the credentials provider")
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("respond: %v", err)
	}
}

// TestAuthRealmCap is the L4 regression for realms: a server that names a new
// realm on every challenge gets at most maxRealmsPerOrigin provider calls.
func TestAuthRealmCap(t *testing.T) {
	t.Parallel()
	srv := challengeServer(t, http.StatusUnauthorized, func(n int) string { return fmt.Sprintf("realm-%d", n) })
	var calls atomic.Int32
	prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		calls.Add(1)
		return fs.Credentials{Username: "u", Password: "p"}, nil
	})
	// Each request answers a few challenges (maxAuthRound), so several
	// requests are needed to reach the cap.
	c := newTestClient(t, Config{Auth: &Auth{Credentials: prov, AllowInsecureAuth: true}})
	var last error
	for range 20 {
		resp, err := c.Do(t.Context(), newReq(t, "GET", srv.URL+"/", ""))
		if resp != nil {
			_ = resp.Body.Close()
		}
		last = err
	}
	if !errors.Is(last, ErrAuthFailed) {
		t.Errorf("last error = %v, want ErrAuthFailed", last)
	}
	if n := calls.Load(); n > maxRealmsPerOrigin {
		t.Errorf("provider called %d times, want at most %d", n, maxRealmsPerOrigin)
	}
}

// TestAuthProviderCallsPerOriginCap: successes reset the per-realm attempts
// but not the total for the origin.
func TestAuthProviderCallsPerOriginCap(t *testing.T) {
	t.Parallel()
	var calls int
	prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		calls++
		return fs.Credentials{Username: "u", Password: "p"}, nil
	})
	a := newAuthState(&Auth{Credentials: prov, AllowInsecureAuth: true})
	const origin = "http://example.test:80"
	req := newReq(t, "GET", "http://example.test/", "")
	h := http.Header{"Www-Authenticate": {`Basic realm="r"`}}
	var used *session
	var err error
	for range 40 {
		var s *session
		if s, err = a.respond(t.Context(), origin, req, "", h, used); err != nil {
			break
		}
		a.confirm(origin, s, true)
		used = s
	}
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("error after %d calls = %v, want ErrAuthFailed", calls, err)
	}
	if calls != maxProviderCallsPerOrigin {
		t.Errorf("provider calls = %d, want %d", calls, maxProviderCallsPerOrigin)
	}
}

// TestAuthAttemptsSurviveNon2xx: a 403 (or a redirect) after credentials were
// sent confirms the session for preemptive use but does not reset the
// attempt count; only a 2xx does.
func TestAuthAttemptsSurviveNon2xx(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status       int
		wantAttempts int
	}{
		{http.StatusForbidden, 1},
		{http.StatusOK, 0},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			t.Parallel()
			srv := challengeServer(t, tc.status, func(int) string { return "files" })
			c := newTestClient(t, Config{Auth: &Auth{Credentials: staticCreds("u", "p"), AllowInsecureAuth: true}})
			resp, err := c.Do(t.Context(), newReq(t, "GET", srv.URL+"/", ""))
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			c.auth.mu.Lock()
			got := c.auth.origin(originKey(mustURL(t, srv.URL))).attempts["files"]
			c.auth.mu.Unlock()
			if got != tc.wantAttempts {
				t.Errorf("attempts after %d = %d, want %d", tc.status, got, tc.wantAttempts)
			}
		})
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
