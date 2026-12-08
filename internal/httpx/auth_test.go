package httpx

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"personal/fs"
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
		if req.Kind != "webdav" || req.Realm != "files" || req.Attempt != 1 || req.Username != "hint" || req.Host == "" {
			t.Errorf("request = %+v", req)
		}
		return fs.Credentials{Username: "u", Password: "p"}, nil
	})
	c := newTestClient(t, Config{TLSConfig: tlsFor(srv), Auth: &Auth{Kind: "webdav", Credentials: prov}})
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
		hosts = append(hosts, r.Host)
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
