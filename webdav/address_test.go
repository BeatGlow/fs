package webdav

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

func TestDialWithAddress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		addr netip.Addr
		ok   bool
	}{
		{name: "pinned address reaches the server", addr: netip.MustParseAddr("127.0.0.1"), ok: true},
		{name: "no address resolves the unresolvable name", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := davtest.NewServer(t, fakeTree(), &davtest.Options{Prefix: "/dav"})
			u, err := url.Parse(srv.URL())
			if err != nil {
				t.Fatal(err)
			}
			u.Host = "nas.invalid:" + u.Port()
			opts := []fs.OpenOption{use(&Options{RetryTimeout: -1, Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }})}
			if tt.addr.IsValid() {
				opts = append(opts, fs.WithAddress(tt.addr))
			}
			f, err := Dial(context.Background(), u.String(), opts...)
			if err != nil {
				if tt.ok {
					t.Fatalf("Dial: %v", err)
				}
				return
			}
			t.Cleanup(func() { _ = f.Close() })
			if !tt.ok {
				t.Fatal("Dial succeeded without the address")
			}
			if !strings.Contains(srv.URL(), "127.0.0.1") {
				t.Fatal("test server is not on loopback")
			}
		})
	}
}
