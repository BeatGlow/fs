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

// TestWithAddressDials checks the address the control connection asks the
// dialer for, so it needs no name resolution: the pinned address with the
// URL's port, or the URL's host without a pin.
func TestWithAddressDials(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		addr netip.Addr
		want string
	}{
		{name: "pinned", addr: netip.MustParseAddr("192.0.2.7"), want: "192.0.2.7:2121"},
		{name: "pinned IPv6", addr: netip.MustParseAddr("2001:db8::7"), want: "[2001:db8::7]:2121"},
		{name: "not pinned", want: "ftp-test.invalid:2121"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			errRefused := errors.New("refused by the test dialer")
			got := make(chan string, 1)
			dial := func(_ context.Context, _, addr string) (net.Conn, error) {
				select {
				case got <- addr:
				default:
				}
				return nil, errRefused
			}
			opts := []pfs.OpenOption{WithDialer(dial)}
			if tc.addr.IsValid() {
				opts = append(opts, pfs.WithAddress(tc.addr))
			}
			f, err := Dial(context.Background(), "ftp://ftp-test.invalid:2121/?retrytimeout=-1s", opts...)
			if err == nil {
				_ = f.Close()
				t.Fatal("Dial succeeded through a dialer that refuses")
			}
			select {
			case a := <-got:
				if a != tc.want {
					t.Errorf("dialed %q, want %q", a, tc.want)
				}
			default:
				t.Fatalf("the dialer was not called; Dial error: %v", err)
			}
		})
	}
}

func isCertError(err error) bool {
	var he *tls.CertificateVerificationError
	return errors.As(err, &he)
}
