package httpx

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
)

// seen records what the server saw of a request.
type seen struct {
	mu   sync.Mutex
	host []string
	sni  []string
}

func (s *seen) add(host, sni string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.host = append(s.host, host)
	s.sni = append(s.sni, sni)
}

func TestAddressPinsOriginHost(t *testing.T) {
	t.Parallel()
	loopback := netip.MustParseAddr("127.0.0.1")
	tests := []struct {
		name      string
		tls       bool
		leafNames []string // DNS names in the server certificate
		host      string   // host name in the URL
		wantTrust int      // provider calls
	}{
		{name: "https, certificate for the URL host", tls: true, leafNames: []string{"nas.invalid"}, host: "nas.invalid", wantTrust: 0},
		{name: "https, certificate for another name", tls: true, leafNames: []string{"other.invalid"}, host: "nas.invalid", wantTrust: 1},
		{name: "plain http", host: "nas.invalid", wantTrust: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got seen
			ca := newTestCA(t)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sni := ""
				if r.TLS != nil {
					sni = r.TLS.ServerName
				}
				got.add(r.Host, sni)
				_, _ = w.Write([]byte("ok"))
			}))
			scheme := "http"
			if tt.tls {
				scheme = "https"
				srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, tt.leafNames, nil)}}
				srv.StartTLS()
			} else {
				srv.Start()
			}
			t.Cleanup(srv.Close)
			_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			origin := &url.URL{Scheme: scheme, Host: net.JoinHostPort(tt.host, port), Path: "/"}

			var asked atomic.Int32
			cfg := Config{
				TLSConfig: &tls.Config{RootCAs: ca.pool},
				Address:   loopback,
				Origin:    origin,
				// The environment may name a proxy; the test is about the direct dial.
				Proxy:        func(*http.Request) (*url.URL, error) { return nil, nil },
				RetryTimeout: -1,
			}
			if tt.tls {
				cfg.Trust = &Trust{URL: origin, Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
					asked.Add(1)
					return false, nil
				})}
			}
			c := newTestClient(t, cfg)
			_, _, err = do(t, c, newReq(t, "GET", origin.String(), ""))
			if tt.wantTrust == 0 && err != nil {
				t.Fatalf("Do: %v", err)
			}
			if tt.wantTrust > 0 && err == nil {
				t.Fatal("certificate for another name accepted")
			}
			if int(asked.Load()) != tt.wantTrust {
				t.Errorf("provider asked %d times, want %d", asked.Load(), tt.wantTrust)
			}
			if err != nil {
				return
			}
			got.mu.Lock()
			defer got.mu.Unlock()
			if len(got.host) != 1 || got.host[0] != origin.Host {
				t.Errorf("Host header = %q, want %q", got.host, origin.Host)
			}
			if tt.tls && got.sni[0] != tt.host {
				t.Errorf("SNI = %q, want %q", got.sni[0], tt.host)
			}
		})
	}
}

func TestAddressOnlyForOrigin(t *testing.T) {
	t.Parallel()
	origin := &url.URL{Scheme: "https", Host: "nas.invalid"}
	pin := netip.MustParseAddr("fe80::1%en0")
	tests := []struct {
		name    string
		address string
		want    string
	}{
		{name: "origin, default port", address: "nas.invalid:443", want: "[fe80::1%en0]:443"},
		{name: "origin, any case", address: "NAS.invalid:443", want: "[fe80::1%en0]:443"},
		{name: "origin, other port", address: "nas.invalid:8443", want: "[fe80::1%en0]:8443"},
		{name: "other host", address: "cdn.invalid:443", want: "cdn.invalid:443"},
		{name: "proxy", address: "proxy.invalid:3128", want: "proxy.invalid:3128"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var dialed string
			dial := pinnedDial(func(_ context.Context, _, address string) (net.Conn, error) {
				dialed = address
				return nil, net.ErrClosed
			}, pin, origin)
			_, _ = dial(context.Background(), "tcp", tt.address)
			if dialed != tt.want {
				t.Errorf("dialed %q, want %q", dialed, tt.want)
			}
		})
	}
}

func TestAddressPinsSameHostUpgrade(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	secure.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, []string{"nas.invalid"}, nil)}}
	secure.StartTLS()
	t.Cleanup(secure.Close)
	_, tlsPort, err := net.SplitHostPort(secure.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://"+net.JoinHostPort("nas.invalid", tlsPort)+"/")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(plain.Close)
	_, plainPort, err := net.SplitHostPort(plain.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var dialed []string
	dialer := &net.Dialer{}
	origin := &url.URL{Scheme: "http", Host: net.JoinHostPort("nas.invalid", plainPort), Path: "/"}
	cfg := Config{
		TLSConfig: &tls.Config{RootCAs: ca.pool},
		Address:   netip.MustParseAddr("127.0.0.1"),
		Origin:    origin,
		Proxy:     func(*http.Request) (*url.URL, error) { return nil, nil },
		// The test ports differ, so this is not the 80 to 443 pair that
		// sameHostUpgrade allows by itself.
		AllowCrossOrigin: true,
		RetryTimeout:     -1,
	}
	cfg.Transport = transportWith(cfg, func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, address)
		mu.Unlock()
		return dialer.DialContext(ctx, network, address)
	})
	c := newTestClient(t, cfg)
	status, body, err := do(t, c, newReq(t, "GET", origin.String(), ""))
	if err != nil || status != 200 || body != "secure" {
		t.Fatalf("Do = %d, %q, %v", status, body, err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{net.JoinHostPort("127.0.0.1", plainPort), net.JoinHostPort("127.0.0.1", tlsPort)}
	if !slices.Equal(dialed, want) {
		t.Errorf("dialed %q, want %q", dialed, want)
	}
}

func TestAddressUnsetDialsAsAsked(t *testing.T) {
	t.Parallel()
	var dialed string
	dial := pinnedDial(func(_ context.Context, _, address string) (net.Conn, error) {
		dialed = address
		return nil, net.ErrClosed
	}, netip.Addr{}, &url.URL{Scheme: "http", Host: "nas.invalid"})
	_, _ = dial(context.Background(), "tcp", "nas.invalid:80")
	if dialed != "nas.invalid:80" {
		t.Errorf("dialed %q", dialed)
	}
}

func TestAcceptedCacheIsPerHost(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	// One certificate valid for neither name, so every handshake asks.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, []string{"unrelated.invalid"}, nil)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	var asked atomic.Int32
	tr := &Trust{URL: &url.URL{Scheme: "https", Host: "a.invalid:" + port}, Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
		asked.Add(1)
		return true, nil
	})}
	c := newTestClient(t, Config{
		TLSConfig:    &tls.Config{RootCAs: ca.pool},
		Trust:        tr,
		Address:      netip.MustParseAddr("127.0.0.1"),
		Origin:       &url.URL{Scheme: "https", Host: "a.invalid:" + port},
		Proxy:        func(*http.Request) (*url.URL, error) { return nil, nil },
		RetryTimeout: -1,
	})
	// A second host reached through the same pinned dialer would need its
	// own address; use a second client sharing the Trust instead, which is
	// what a cross-host redirect to a host with the same certificate is.
	c2 := newTestClient(t, Config{
		TLSConfig:    &tls.Config{RootCAs: ca.pool},
		Trust:        tr,
		Address:      netip.MustParseAddr("127.0.0.1"),
		Origin:       &url.URL{Scheme: "https", Host: "b.invalid:" + port},
		Proxy:        func(*http.Request) (*url.URL, error) { return nil, nil },
		RetryTimeout: -1,
	})
	steps := []struct {
		name string
		c    *Client
		host string
		want int32 // cumulative provider calls
	}{
		{name: "first host asks", c: c, host: "a.invalid", want: 1},
		{name: "first host again is cached", c: c, host: "a.invalid", want: 1},
		{name: "second host asks again", c: c2, host: "b.invalid", want: 2},
		{name: "second host again is cached", c: c2, host: "b.invalid", want: 2},
	}
	for _, s := range steps {
		if _, _, err := do(t, s.c, newReq(t, "GET", "https://"+s.host+":"+port+"/", "")); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if got := asked.Load(); got != s.want {
			t.Fatalf("%s: provider asked %d times, want %d", s.name, got, s.want)
		}
	}
}
