package http_test

import (
	"context"
	"net"
	nethttp "net/http"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
)

func TestOpenWithAddress(t *testing.T) {
	t.Parallel()
	loopback := netip.MustParseAddr("127.0.0.1")
	noProxy := http.WithProxy(func(*nethttp.Request) (*url.URL, error) { return nil, nil })
	tests := []struct {
		name      string
		tls       bool
		host      string // the cert of idxtest's TLS server is valid for example.com
		addr      netip.Addr
		wantOpen  bool
		wantAsked int32
	}{
		{name: "https, name in certificate", tls: true, host: "example.com", addr: loopback, wantOpen: true},
		{name: "https, name not in certificate asks", tls: true, host: "nas.invalid", addr: loopback, wantAsked: 1},
		{name: "plain http", host: "nas.invalid", addr: loopback, wantOpen: true},
		{name: "plain http without address", host: "nas.invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var srv *idxtest.Server
			if tt.tls {
				srv = idxtest.NewTLS(tree(), idxtest.Options{})
			} else {
				srv = idxtest.New(tree(), idxtest.Options{})
			}
			t.Cleanup(srv.Close)
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			_, port, _ := net.SplitHostPort(u.Host)
			u.Host = net.JoinHostPort(tt.host, port)

			var asked atomic.Int32
			helper := fs.NewHelper(fs.Helper{Trust: func(context.Context, fs.TrustRequest) (bool, error) {
				asked.Add(1)
				return false, nil
			}})
			opts := []fs.OpenOption{http.WithRetryTimeout(-1), noProxy, fs.WithCredentials(helper)}
			if tt.tls {
				opts = append(opts, fs.WithRootCAs(srv.TLSConfig().RootCAs))
			}
			if tt.addr.IsValid() {
				opts = append(opts, fs.WithAddress(tt.addr))
			}
			f, err := fs.Open(context.Background(), u.String()+"/", opts...)
			if err == nil {
				_ = f.(*http.FS).Close()
			}
			if (err == nil) != tt.wantOpen {
				t.Errorf("Open error = %v, want success %v", err, tt.wantOpen)
			}
			if asked.Load() != tt.wantAsked {
				t.Errorf("trust provider asked %d times, want %d", asked.Load(), tt.wantAsked)
			}
		})
	}
}
