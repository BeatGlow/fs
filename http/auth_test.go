package http_test

import (
	"context"
	"errors"
	gofs "io/fs"
	gohttp "net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
)

// basicServer demands Basic credentials test:secret on every request.
func basicServer(t *testing.T) *idxtest.Server {
	t.Helper()
	srv := idxtest.New(tree(), idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
		if u, p, ok := r.BasicAuth(); !ok || u != "test" || p != "secret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="files"`)
			gohttp.Error(w, "auth", gohttp.StatusUnauthorized)
			return true
		}
		return false
	}})
	t.Cleanup(srv.Close)
	return srv
}

func TestAuth_BasicProvider(t *testing.T) {
	t.Parallel()
	srv := basicServer(t)
	var calls atomic.Int32
	prov := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		calls.Add(1)
		if req.URL == nil || req.URL.Scheme != "http" || req.Realm != "files" {
			t.Errorf("request = %+v", req)
		}
		return fs.Credentials{Username: "test", Password: "secret"}, nil
	})
	// Basic over plain http needs the explicit opt-in.
	f, err := http.Dial(t.Context(), srv.URL+"/", with(http.Options{AllowInsecureAuth: true}), fs.WithCredentials(prov))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := f.ReadFile("a b.txt"); err != nil || string(b) != "twelve bytes" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	if calls.Load() != 1 {
		t.Errorf("provider called %d times, want 1 (cached)", calls.Load())
	}
}

func TestAuth_URLPasswordAndRefusals(t *testing.T) {
	t.Parallel()
	srv := basicServer(t)
	u, _ := url.Parse(srv.URL + "/")

	u.User = url.UserPassword("test", "secret")
	if _, err := http.Dial(t.Context(), u.String(), with(http.Options{AllowInsecureAuth: true})); err != nil {
		t.Errorf("userinfo password: %v", err)
	}
	// Without the opt-in, Basic is not sent over plain http.
	if _, err := http.Dial(t.Context(), u.String()); !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("insecure basic: err = %v, want ErrPermission", err)
	}
	// Wrong password: rejected, and the error names no password.
	u.User = url.UserPassword("test", "wrong")
	_, err := http.Dial(t.Context(), u.String(), with(http.Options{AllowInsecureAuth: true}))
	if !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("wrong password: err = %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "wrong") {
		t.Errorf("error leaks the password: %v", err)
	}
	// No credentials at all.
	if _, err := http.Dial(t.Context(), srv.URL+"/"); !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("anonymous: err = %v", err)
	}
}

func TestAuth_Bearer(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
			gohttp.Error(w, "auth", gohttp.StatusUnauthorized)
			return true
		}
		return false
	}})
	t.Cleanup(srv.Close)
	f, err := http.Dial(t.Context(), srv.URL+"/", with(http.Options{AllowInsecureAuth: true, BearerToken: func(context.Context) (string, error) { return "tok", nil }}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadDir("docs"); err != nil {
		t.Fatal(err)
	}
}

func TestAuth_Digest(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{Digest: &idxtest.Digest{User: "test", Password: "secret"}})
	t.Cleanup(srv.Close)
	good := fs.StaticCredentials(fs.Credentials{Username: "test", Password: "secret"})
	// Digest never sends the password, so plain http needs no opt-in.
	f, err := http.Dial(t.Context(), srv.URL+"/", fs.WithCredentials(good))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := f.ReadFile("a b.txt"); err != nil || string(b) != "twelve bytes" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	bad := fs.StaticCredentials(fs.Credentials{Username: "test", Password: "nope"})
	if _, err := http.Dial(t.Context(), srv.URL+"/", fs.WithCredentials(bad)); !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("wrong password: err = %v", err)
	}
}

func TestRedirects_CrossOriginFileRefused(t *testing.T) {
	t.Parallel()
	f, _ := dial(t, idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
		if r.URL.Path == "/a%20b.txt" || r.URL.Path == "/a b.txt" {
			gohttp.Redirect(w, r, "http://example.invalid/steal", gohttp.StatusFound)
			return true
		}
		return false
	}}, nil)
	if _, err := f.Stat("a b.txt"); err == nil {
		t.Fatal("Stat followed a cross-origin redirect")
	}
}
