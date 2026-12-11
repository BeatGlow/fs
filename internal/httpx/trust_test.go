package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
)

func tlsServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// trustGet fetches rawURL with a client that has trust t and no TLS
// configuration of its own, so the system roots apply.
func trustGet(t *testing.T, rawURL string, tr *Trust) error {
	t.Helper()
	c := newTestClient(t, Config{Trust: tr, RetryTimeout: -1})
	status, body, err := do(t, c, newReq(t, "GET", rawURL, ""))
	if err == nil && (status != 200 || body != "ok") {
		t.Fatalf("status %d body %q", status, body)
	}
	return err
}

func openURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestTLSWithoutTrustFails(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	var unknown x509.UnknownAuthorityError
	for name, tr := range map[string]*Trust{
		"no trust":       nil,
		"empty trust":    {URL: openURL(t, srv.URL)},
		"provider false": {URL: openURL(t, srv.URL), Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) { return false, nil })},
		"other pin":      {URL: openURL(t, srv.URL), Pins: []string{fs.Fingerprint([]byte("not the cert"))}},
	} {
		if err := trustGet(t, srv.URL, tr); !errors.As(err, &unknown) {
			t.Errorf("%s: error = %v, want unknown authority", name, err)
		}
	}
}

func TestTLSPin(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	fp := fs.Fingerprint(srv.Certificate().Raw)
	var asked atomic.Int32
	tr := &Trust{
		URL:  openURL(t, srv.URL),
		Pins: []string{fs.Fingerprint([]byte("other")), fp},
		Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
			asked.Add(1)
			return false, nil
		}),
	}
	if err := trustGet(t, srv.URL, tr); err != nil {
		t.Fatalf("pinned certificate: %v", err)
	}
	if asked.Load() != 0 {
		t.Error("provider asked although the pin matched")
	}
}

func TestTLSTrustProvider(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	var (
		got   fs.TrustRequest
		calls atomic.Int32
	)
	tr := &Trust{
		URL:  openURL(t, strings.Replace(srv.URL, "https://", "https://bob:secret@", 1)),
		Name: "nas",
		Provider: fs.TrustFunc(func(_ context.Context, req fs.TrustRequest) (bool, error) {
			calls.Add(1)
			got = req
			return true, nil
		}),
	}
	c := newTestClient(t, Config{Trust: tr, RetryTimeout: -1})
	for range 3 { // later requests, also on new connections, don't ask again
		if status, body, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 || body != "ok" {
			t.Fatalf("GET = %d %q %v", status, body, err)
		}
		c.CloseIdleConnections()
	}
	if calls.Load() != 1 {
		t.Errorf("provider called %d times, want 1 (accepted fingerprint cached)", calls.Load())
	}
	leaf := srv.Certificate().Raw
	switch {
	case got.Type != "x509", got.Name != "nas", got.Reason != "unknown authority", got.Changed:
		t.Errorf("request = %+v", got)
	case !bytes.Equal(got.Raw, leaf), got.Fingerprint != fs.Fingerprint(leaf):
		t.Errorf("Raw/Fingerprint mismatch: %s", got.Fingerprint)
	case len(got.Chain) != 1 || !bytes.Equal(got.Chain[0], leaf):
		t.Errorf("Chain = %d certificates", len(got.Chain))
	case got.URL == nil || got.URL.User.Username() != "bob" || strings.Contains(got.URL.String(), "secret"):
		t.Errorf("URL = %v, want user kept and password dropped", got.URL)
	}
}

func TestTLSTrustCacheIsPerClient(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	var calls atomic.Int32
	prov := fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) { calls.Add(1); return true, nil })
	for range 2 {
		if err := trustGet(t, srv.URL, &Trust{URL: openURL(t, srv.URL), Provider: prov}); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Errorf("provider called %d times for 2 file systems, want 2", calls.Load())
	}
}

func TestTLSTrustProviderError(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	boom := errors.New("boom")
	tr := &Trust{URL: openURL(t, srv.URL), Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) { return true, boom })}
	if err := trustGet(t, srv.URL, tr); !errors.Is(err, boom) {
		t.Errorf("error = %v, want boom", err)
	}
}

func TestTLSNameMismatch(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	// The test certificate is valid for 127.0.0.1 and example.com, not localhost.
	local := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	var req fs.TrustRequest
	tr := &Trust{URL: openURL(t, local), Provider: fs.TrustFunc(func(_ context.Context, r fs.TrustRequest) (bool, error) { req = r; return false, nil })}
	c := newTestClient(t, Config{TLSConfig: &tls.Config{RootCAs: pool}, Trust: tr, RetryTimeout: -1})
	var he x509.HostnameError
	if _, _, err := do(t, c, newReq(t, "GET", local, "")); !errors.As(err, &he) {
		t.Fatalf("error = %v, want name mismatch", err)
	}
	if req.Reason != "name mismatch" {
		t.Errorf("Reason = %q, want name mismatch", req.Reason)
	}
}

func TestTLSRootsNeedNoPrompt(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr := &Trust{URL: openURL(t, srv.URL), Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
		t.Error("provider asked although the roots verify the server")
		return false, nil
	})}
	c := newTestClient(t, Config{TLSConfig: &tls.Config{RootCAs: pool}, Trust: tr, RetryTimeout: -1})
	if status, body, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 || body != "ok" {
		t.Fatalf("GET = %d %q %v", status, body, err)
	}
}

func TestTLSInsecureSkipsEverything(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	tr := &Trust{URL: openURL(t, srv.URL), Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
		t.Error("provider asked under InsecureSkipVerify")
		return false, nil
	})}
	c := newTestClient(t, Config{TLSConfig: &tls.Config{InsecureSkipVerify: true}, Trust: tr, RetryTimeout: -1}) //nolint:gosec // testing the insecure option
	if _, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil {
		t.Fatal(err)
	}
}

func TestTLSChangedWithPinStore(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	u := openURL(t, srv.URL)
	path := filepath.Join(t.TempDir(), "pins")
	old := fs.Fingerprint([]byte("the old certificate"))
	if err := os.WriteFile(path, []byte(u.Host+" "+old+" x509\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var asked []fs.TrustRequest
	store := fs.NewPinStore(path, fs.TrustFunc(func(_ context.Context, r fs.TrustRequest) (bool, error) {
		asked = append(asked, r)
		return false, nil
	}))
	if err := trustGet(t, srv.URL, &Trust{URL: u, Provider: store}); err == nil {
		t.Fatal("changed certificate accepted")
	}
	if len(asked) != 1 || !asked[0].Changed || asked[0].Fingerprint != fs.Fingerprint(srv.Certificate().Raw) {
		t.Fatalf("asked = %+v, want one request with Changed", asked)
	}

	// A host without a pin is not "changed", and accepting stores the pin.
	other := filepath.Join(t.TempDir(), "pins2")
	asked = nil
	store = fs.NewPinStore(other, fs.TrustFunc(func(_ context.Context, r fs.TrustRequest) (bool, error) {
		asked = append(asked, r)
		return true, nil
	}))
	if err := trustGet(t, srv.URL, &Trust{URL: u, Provider: store}); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0].Changed {
		t.Fatalf("asked = %+v, want one request without Changed", asked)
	}
	// A new file system trusts the stored pin without asking.
	asked = nil
	if err := trustGet(t, srv.URL, &Trust{URL: u, Provider: store}); err != nil || len(asked) != 0 {
		t.Errorf("stored pin: err = %v, asked %d times", err, len(asked))
	}
}

func TestNewTrust(t *testing.T) {
	t.Parallel()
	u := openURL(t, "https://alice:pw@h/x")
	cfg, err := fs.NewOpenConfig("https")
	if err != nil {
		t.Fatal(err)
	}
	if tr, roots := NewTrust(cfg, u, ""); tr != nil || roots != nil {
		t.Errorf("NewTrust with nothing = %v, %v, want nil, nil", tr, roots)
	}
	fp := fs.Fingerprint([]byte("x"))
	prov := fs.NewHelper(fs.Helper{Trust: func(context.Context, fs.TrustRequest) (bool, error) { return true, nil }})
	cfg, err = fs.NewOpenConfig("https", fs.WithCredentials(prov), fs.TrustFingerprints(fp))
	if err != nil {
		t.Fatal(err)
	}
	tr, _ := NewTrust(cfg, u, "nas")
	if tr == nil || tr.Provider == nil || len(tr.Pins) != 1 || tr.Name != "nas" || strings.Contains(tr.URL.String(), "pw") {
		t.Errorf("NewTrust = %+v", tr)
	}
	// Credentials that are not a TrustProvider give pins only.
	cfg, _ = fs.NewOpenConfig("https", fs.WithCredentials(fs.StaticCredentials(fs.Credentials{})), fs.TrustFingerprints(fp))
	if tr, _ := NewTrust(cfg, u, ""); tr == nil || tr.Provider != nil {
		t.Errorf("NewTrust = %+v, want pins and no provider", tr)
	}
}

func TestTrustFailureClasses(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	tests := []struct {
		name  string
		trust *Trust
		isErr error
	}{
		{name: "pin mismatch", trust: &Trust{Pins: []string{fs.Fingerprint([]byte("x"))}}},
		{name: "provider declines", trust: &Trust{Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) { return false, nil })}},
		{name: "provider fails", trust: &Trust{Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) { return false, errBoom })}, isErr: errBoom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.trust.URL = openURL(t, srv.URL)
			err := trustGet(t, srv.URL, tt.trust)
			if !errors.Is(err, fs.ErrUntrusted) || fs.Classify(err) != fs.ClassTrust {
				t.Fatalf("err = %v, class %v", err, fs.Classify(err))
			}
			if tt.isErr != nil && !errors.Is(err, tt.isErr) {
				t.Errorf("err = %v, want it to wrap %v", err, tt.isErr)
			}
			if tt.isErr == nil {
				var unknown x509.UnknownAuthorityError
				if !errors.As(err, &unknown) {
					t.Errorf("err = %v, want the x509 error reachable with errors.As", err)
				}
			}
		})
	}
}

var errBoom = errors.New("boom")

func TestTrustNoCertificate(t *testing.T) {
	t.Parallel()
	err := (&Trust{}).verify(tls.ConnectionState{}, nil)
	if !errors.Is(err, fs.ErrUntrusted) {
		t.Errorf("err = %v, want fs.ErrUntrusted", err)
	}
}

func TestNoTrustKeepsVerificationError(t *testing.T) {
	t.Parallel()
	srv := tlsServer(t)
	err := trustGet(t, srv.URL, nil)
	var cve *tls.CertificateVerificationError
	if !errors.As(err, &cve) || fs.Classify(err) != fs.ClassTrust {
		t.Errorf("err = %v (%T), class %v", err, err, fs.Classify(err))
	}
}
