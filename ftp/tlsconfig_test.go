package ftp

import (
	"context"
	"crypto/tls"
	"testing"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestTLSConfigKeepsRoots: a TLSConfig without RootCAs still gets the roots
// from fs.WithRootCAs, and the config's own verification stays in charge
// when it has one.
func TestTLSConfigKeepsRoots(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		cfg     *tls.Config
		roots   bool
		wantErr bool
	}{
		{name: "empty config with fs.WithRootCAs", cfg: &tls.Config{}, roots: true},
		{name: "empty config, untrusted", cfg: &tls.Config{}, wantErr: true},
		{name: "insecure config", cfg: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // test of the opt-out
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &ftptest.Options{TLS: ftptest.TLSExplicit})
			opts := []pfs.OpenOption{WithTLSConfig(tc.cfg)}
			if tc.roots {
				opts = append(opts, pfs.WithRootCAs(srv.RootCAs))
			}
			f, err := Dial(context.Background(), urlFor(srv, "ftp", "/", "tls=explicit"), opts...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Dial error = %v, want error %v", err, tc.wantErr)
			}
			if err == nil {
				_ = f.Close()
			}
		})
	}
}
