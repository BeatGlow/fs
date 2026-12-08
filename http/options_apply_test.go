package http_test

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	nethttp "net/http"
	"sync/atomic"
	"testing"

	pfs "personal/fs"
	"personal/fs/http"
	"personal/fs/http/internal/idxtest"
	"personal/fs/internal/urlopt"
)

func TestOptions_Precedence(t *testing.T) {
	t.Parallel()
	var ua atomic.Value
	srv := idxtest.New(tree(), idxtest.Options{Intercept: func(_ nethttp.ResponseWriter, r *nethttp.Request) bool {
		ua.Store(r.UserAgent())
		return false
	}})
	t.Cleanup(srv.Close)
	tests := []struct {
		name string
		url  string
		opts []pfs.OpenOption
		want string
	}{
		{"default", "/", nil, "personal/fs"},
		{"url over default", "/?useragent=from-url", nil, "from-url"},
		{"option over url", "/?useragent=from-url", []pfs.OpenOption{http.WithUserAgent("opt")}, "opt"},
		{"last option wins", "/", []pfs.OpenOption{http.WithUserAgent("first"), http.WithUserAgent("second")}, "second"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pfs.Open(t.Context(), srv.URL+tc.url, tc.opts...); err != nil {
				t.Fatal(err)
			}
			if got, _ := ua.Load().(string); got != tc.want {
				t.Errorf("User-Agent = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOptions_WrongKind(t *testing.T) {
	t.Parallel()
	_, err := pfs.Open(t.Context(), "file:///tmp", http.WithStatMissing())
	if !errors.Is(err, pfs.ErrOptionKind) {
		t.Fatalf("err = %v, want ErrOptionKind", err)
	}
}

func TestOptions_ApplyOpenKinds(t *testing.T) {
	t.Parallel()
	var c pfs.OpenConfig
	http.WithStatMissing().ApplyOpen(&c)
	for kind, want := range map[string]int{"http": 1, "https": 1, "HTTPS": 1, "nfs": 0} {
		if got := len(c.ProtocolOptions(kind)); got != want {
			t.Errorf("ProtocolOptions(%q) = %d values, want %d", kind, got, want)
		}
	}
}

func TestOptions_DialAppliesInOrder(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	_, err := http.Dial(t.Context(), srv.URL+"/", http.WithListingLimits(0, 1000), http.WithListingLimits(0, 2))
	if !errors.Is(err, http.ErrTooManyEntries) {
		t.Fatalf("err = %v, want ErrTooManyEntries", err)
	}
	f, err := http.Dial(t.Context(), srv.URL+"/", http.WithListingLimits(0, 2), http.WithListingLimits(0, 1000))
	if err != nil {
		t.Fatalf("later option did not win: %v", err)
	}
	_ = f.Close()
}

func TestOptions_CredentialsAndLoggerOptions(t *testing.T) {
	t.Parallel()
	srv := basicServer(t)
	good := pfs.StaticCredentials(pfs.Credentials{Username: "test", Password: "secret"})
	// http.WithCredentials works with Dial and with fs.Open, and beats
	// fs.WithCredentials whichever of the two is given first.
	if _, err := http.Dial(t.Context(), srv.URL+"/", http.WithCredentials(good), http.WithInsecureBasic()); err != nil {
		t.Fatalf("Dial: %v", err)
	}
	bad := pfs.StaticCredentials(pfs.Credentials{Username: "test", Password: "no"})
	if _, err := pfs.Open(t.Context(), srv.URL+"/", pfs.WithCredentials(bad), http.WithCredentials(good), http.WithInsecureBasic()); err != nil {
		t.Fatalf("Open with later http.WithCredentials: %v", err)
	}
	if _, err := pfs.Open(t.Context(), srv.URL+"/", http.WithCredentials(bad), pfs.WithCredentials(good), http.WithInsecureBasic()); err == nil {
		t.Fatal("fs.WithCredentials given later must not override http.WithCredentials")
	}
	var logged atomic.Int32
	h := slog.New(countHandler{&logged})
	if _, err := http.Dial(t.Context(), srv.URL+"/", http.WithCredentials(good), http.WithInsecureBasic(), http.WithLogger(h)); err != nil {
		t.Fatal(err)
	}
	if logged.Load() == 0 {
		t.Error("WithLogger received no messages")
	}
}

type countHandler struct{ n *atomic.Int32 }

func (countHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h countHandler) Handle(context.Context, slog.Record) error {
	h.n.Add(1)
	return nil
}
func (h countHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h countHandler) WithGroup(string) slog.Handler      { return h }

func TestOptions_TLSConfigWorks(t *testing.T) {
	t.Parallel()
	srv := idxtest.NewTLS(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	if _, err := pfs.Open(t.Context(), srv.URL+"/"); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if _, err := pfs.Open(t.Context(), srv.URL+"/", http.WithTLSConfig(srv.TLSConfig())); err != nil {
		t.Fatal(err)
	}
}

func TestWithInsecure(t *testing.T) {
	t.Parallel()
	srv := idxtest.NewTLS(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)

	if _, err := http.Dial(t.Context(), srv.URL+"/"); err == nil {
		t.Fatal("untrusted certificate accepted by default")
	}
	var warned atomic.Int32
	f, err := http.Dial(t.Context(), srv.URL+"/", http.WithInsecure(), http.WithLogger(slog.New(countHandler{&warned})))
	if err != nil {
		t.Fatalf("WithInsecure: %v", err)
	}
	if b, err := f.ReadFile("a b.txt"); err != nil || string(b) != "twelve bytes" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	if warned.Load() == 0 {
		t.Error("no warning was logged")
	}

	// With a caller TLS config the flag applies to a clone, keeping its other
	// settings and leaving the caller's value unchanged.
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if _, err := http.Dial(t.Context(), srv.URL+"/", http.WithTLSConfig(cfg), http.WithInsecure()); err != nil {
		t.Fatalf("WithTLSConfig + WithInsecure: %v", err)
	}
	if cfg.InsecureSkipVerify {
		t.Error("WithInsecure changed the caller's tls.Config")
	}
}

func TestInsecureNotSettableFromURL(t *testing.T) {
	t.Parallel()
	srv := idxtest.NewTLS(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	for _, q := range []string{"?insecure", "?insecure=true", "?insecureskipverify=1"} {
		_, err := pfs.Open(t.Context(), srv.URL+"/"+q)
		if !errors.Is(err, urlopt.ErrUnknown) {
			t.Errorf("Open(%q) err = %v, want unknown parameter", q, err)
		}
	}
}
