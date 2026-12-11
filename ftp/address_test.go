package ftp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"testing"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestWithAddress checks that fs.WithAddress pins the address the control
// connection dials while the URL's host stays the identity.
func TestWithAddress(t *testing.T) {
	t.Parallel()
	loopback := netip.MustParseAddr("127.0.0.1")
	tests := []struct {
		name    string
		opts    ftptest.Options
		scheme  string
		addr    netip.Addr
		tlsName string // ServerName set in the TLS config, if any
		wantErr func(error) bool
	}{
		{name: "pinned address connects", scheme: "ftp", addr: loopback},
		{name: "pinned address, mapped IPv6 form", scheme: "ftp", addr: netip.MustParseAddr("::ffff:127.0.0.1")},
		{name: "unpinned name does not resolve", scheme: "ftp", wantErr: isDNSError},
		{
			name: "TLS verifies the URL host, not the address", opts: ftptest.Options{TLS: ftptest.TLSImplicit},
			scheme: "ftps", addr: loopback, wantErr: isCertError,
		},
		{
			name: "TLS with a matching server name", opts: ftptest.Options{TLS: ftptest.TLSImplicit},
			scheme: "ftps", addr: loopback, tlsName: "localhost",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &tc.opts)
			_, port, err := net.SplitHostPort(srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			opts := []pfs.OpenOption{}
			if tc.addr.IsValid() {
				opts = append(opts, pfs.WithAddress(tc.addr))
			}
			if c := tlsFor(srv); c != nil {
				c.ServerName = tc.tlsName
				opts = append(opts, WithTLSConfig(c))
			}
			f, err := Dial(context.Background(), tc.scheme+"://ftp-test.invalid:"+port+"/", opts...)
			if tc.wantErr != nil {
				if err == nil {
					_ = f.Close()
					t.Fatal("Dial succeeded, want an error")
				}
				if !tc.wantErr(err) {
					t.Errorf("Dial error = %v, not the expected kind", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer func() { _ = f.Close() }()
			if _, err := f.ReadDir("music"); err != nil {
				t.Errorf("ReadDir: %v", err)
			}
		})
	}
}

func isDNSError(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de)
}

func isCertError(err error) bool {
	var he *tls.CertificateVerificationError
	return errors.As(err, &he)
}
