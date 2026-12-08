package http_test

import (
	"errors"
	nethttp "net/http"
	"sync/atomic"
	"testing"

	pfs "personal/fs"
	"personal/fs/http"
	"personal/fs/http/internal/idxtest"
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

func TestOptions_DialOptionsApplyToCopy(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	base := &http.Options{MaxEntries: 1000}
	f, err := http.Dial(t.Context(), srv.URL+"/", base, http.WithLimits(0, 2))
	if err == nil {
		_ = f.Close()
		t.Fatal("Dial with MaxEntries 2 succeeded on a larger listing")
	}
	if !errors.Is(err, http.ErrTooManyEntries) {
		t.Fatalf("err = %v", err)
	}
	if base.MaxEntries != 1000 {
		t.Errorf("Dial changed the caller's Options: MaxEntries = %d", base.MaxEntries)
	}
}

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
