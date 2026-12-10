package discover

import (
	"context"
	"net/url"
	"testing"

	"github.com/BeatGlow/fs"
)

// TestProviderKeepsOptionalInterfaces checks that the wrapper that names
// the discovered server keeps the KeyProvider and TrustProvider methods of
// the application's provider, and only those it has.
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
		{name: "credentials only", h: fs.Helper{Credentials: creds}},
		{name: "keys", h: fs.Helper{Credentials: creds, Keys: keys}, wantKeys: true},
		{name: "trust", h: fs.Helper{Credentials: creds, Trust: trust}, wantTrust: true},
		{name: "all", h: fs.Helper{Credentials: creds, Keys: keys, Trust: trust}, wantKeys: true, wantTrust: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := &Server{tbl: &table{}, info: ServerInfo{Name: "NAS"}, origin: "mdns"}
			p := s.provider(fs.NewHelper(tt.h))
			if _, ok := p.(fs.KeyProvider); ok != tt.wantKeys {
				t.Errorf("KeyProvider = %v, want %v", ok, tt.wantKeys)
			}
			if _, ok := p.(fs.TrustProvider); ok != tt.wantTrust {
				t.Errorf("TrustProvider = %v, want %v", ok, tt.wantTrust)
			}
		})
	}
}
