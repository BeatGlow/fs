package discover

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/BeatGlow/fs"
)

// TestProviderKeepsOptionalInterfaces checks that the wrapper that names
// the discovered server keeps the KeyProvider and TrustProvider methods of
// the application's provider, and only the key one if it has it. The
// wrapper is always a TrustProvider, which declines when the application's
// provider is not one.
func TestProviderKeepsOptionalInterfaces(t *testing.T) {
	t.Parallel()
	creds := func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{}, fs.ErrNoCredentials
	}
	keys := func(context.Context, *url.URL) ([]fs.Key, error) { return nil, nil }
	trust := func(context.Context, fs.TrustRequest) (bool, error) { return true, nil }
	tests := []struct {
		name      string
		h         fs.Helper
		wantKeys  bool
		wantTrust bool
	}{
		{name: "credentials only", h: fs.Helper{Credentials: creds}, wantTrust: true},
		{name: "keys", h: fs.Helper{Credentials: creds, Keys: keys}, wantKeys: true, wantTrust: true},
		{name: "trust", h: fs.Helper{Credentials: creds, Trust: trust}, wantTrust: true},
		{name: "all", h: fs.Helper{Credentials: creds, Keys: keys, Trust: trust}, wantKeys: true, wantTrust: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := &Server{tbl: &table{}, info: ServerInfo{Name: "NAS"}, origin: "mdns"}
			p := s.provider(fs.NewHelper(tt.h), true)
			if _, ok := p.(fs.KeyProvider); ok != tt.wantKeys {
				t.Errorf("KeyProvider = %v, want %v", ok, tt.wantKeys)
			}
			if _, ok := p.(fs.TrustProvider); ok != tt.wantTrust {
				t.Errorf("TrustProvider = %v, want %v", ok, tt.wantTrust)
			}
		})
	}
}

func TestOpenOptionsWithoutOptIn(t *testing.T) {
	t.Parallel()
	called := 0
	app := fs.NewHelper(fs.Helper{
		Credentials: func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
			called++
			return fs.Credentials{Username: "u", Password: "p"}, nil
		},
		Keys: func(context.Context, *url.URL) ([]fs.Key, error) { called++; return nil, nil },
	})
	var gotReq fs.TrustRequest
	trusting := fs.NewHelper(fs.Helper{Trust: func(_ context.Context, req fs.TrustRequest) (bool, error) {
		gotReq = req
		return true, nil
	}})
	pool := x509.NewCertPool()
	pin := fs.Fingerprint([]byte("key"))
	tests := []struct {
		name      string
		app       fs.CredentialsProvider
		wantTrust bool
	}{
		{name: "no provider", wantTrust: false},
		{name: "provider without trust", app: app, wantTrust: false},
		{name: "provider with trust", app: trusting, wantTrust: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := []fs.OpenOption{fs.TrustFingerprints(pin), fs.WithRootCAs(pool)}
			if tt.app != nil {
				opts = append(opts, fs.WithCredentials(tt.app))
			}
			cfg, err := fs.NewOpenConfig(optionKind, opts...)
			if err != nil {
				t.Fatal(err)
			}
			tbl := newTable(Options{}, cfg)
			s := &Server{tbl: tbl, kind: testKind, info: ServerInfo{Name: "NAS"}, origin: "mdns"}
			got, err := fs.NewOpenConfig(testKind, tbl.openOptions(s)...)
			if err != nil {
				t.Fatal(err)
			}
			if got.Credentials == nil {
				t.Fatal("no credentials provider: the file system would apply its own host-key policy")
			}
			if _, err := got.Credentials.Credentials(context.Background(), fs.CredentialRequest{}); !errors.Is(err, fs.ErrNoCredentials) {
				t.Errorf("Credentials error = %v, want ErrNoCredentials", err)
			}
			if _, ok := got.Credentials.(fs.KeyProvider); ok {
				t.Error("the provider offers keys without the opt-in")
			}
			tp, ok := got.Credentials.(fs.TrustProvider)
			if !ok {
				t.Fatal("the provider is not a TrustProvider")
			}
			gotReq = fs.TrustRequest{}
			accepted, err := tp.Trust(context.Background(), fs.TrustRequest{Type: "ssh-ed25519"})
			if err != nil || accepted != tt.wantTrust {
				t.Errorf("Trust = %v, %v; want %v", accepted, err, tt.wantTrust)
			}
			if tt.wantTrust && gotReq.Name != "NAS" {
				t.Errorf("TrustRequest.Name = %q, want NAS", gotReq.Name)
			}
			if called != 0 {
				t.Errorf("the application's credentials were used %d times", called)
			}
			if p := got.TrustedFingerprints(); len(p) != 1 || p[0] != pin {
				t.Errorf("fingerprints = %v, want [%s]", p, pin)
			}
			if got.RootCAs() != pool {
				t.Error("root CAs were not passed on")
			}
		})
	}
}

func TestProviderNamesTrustRequestWithOptIn(t *testing.T) {
	t.Parallel()
	var got fs.TrustRequest
	app := fs.NewHelper(fs.Helper{Trust: func(_ context.Context, req fs.TrustRequest) (bool, error) {
		got = req
		return true, nil
	}})
	s := &Server{tbl: &table{}, info: ServerInfo{Name: "NAS"}, origin: "mdns"}
	tp := s.provider(app, true).(fs.TrustProvider)
	if ok, err := tp.Trust(context.Background(), fs.TrustRequest{}); !ok || err != nil || got.Name != "NAS" {
		t.Errorf("Trust = %v, %v with Name %q", ok, err, got.Name)
	}
}

func TestOpenOptionsRejectCredentials(t *testing.T) {
	t.Parallel()
	prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{}, nil
	})
	if _, err := Open(context.Background(), WithOpenOptions(fs.WithCredentials(prov))); err == nil || !strings.Contains(err.Error(), "WithDiscoveredCredentials") {
		t.Errorf("Open with WithCredentials in OpenOptions = %v, want an error naming WithDiscoveredCredentials", err)
	}
}

func TestOpenOptionsRejectNilCredentials(t *testing.T) {
	t.Parallel()
	for _, o := range []fs.OpenOption{fs.WithCredentials(nil), fs.WithCredentials(fs.NewHelper(fs.Helper{}))} {
		if _, err := Open(context.Background(), WithOpenOptions(o)); err == nil || !strings.Contains(err.Error(), "WithDiscoveredCredentials") {
			t.Errorf("Open with credentials option %T = %v, want an error naming WithDiscoveredCredentials", o, err)
		}
	}
}

func TestOpenOptionsRejectAddress(t *testing.T) {
	t.Parallel()
	for _, addr := range []netip.Addr{netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("192.0.2.1"), {}} {
		_, err := Open(context.Background(), WithOpenOptions(fs.WithAddress(addr)))
		if err == nil || !strings.Contains(err.Error(), "fs.WithAddress") {
			t.Errorf("Open with WithAddress(%v) in OpenOptions = %v, want an error naming fs.WithAddress", addr, err)
		}
	}
}
