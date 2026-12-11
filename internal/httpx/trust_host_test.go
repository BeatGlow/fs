package httpx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
)

// testCA signs leaf certificates for the host-verification tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) leaf(t *testing.T, dns []string, ips []net.IP) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestTLSVerifiesDialedHost(t *testing.T) {
	t.Parallel()
	loopback := net.ParseIP("127.0.0.1")
	tests := []struct {
		name string
		dns  []string
		ips  []net.IP
		host string // "" keeps the IP literal of the test server
		ok   bool
	}{
		{name: "IP literal, no IP SAN", dns: []string{"other.example"}, ok: false},
		{name: "IP literal, other IP SAN", dns: []string{"other.example"}, ips: []net.IP{net.ParseIP("10.9.9.9")}, ok: false},
		{name: "IP literal, matching IP SAN", ips: []net.IP{loopback}, ok: true},
		{name: "DNS name, other name", dns: []string{"other.example"}, host: "localhost", ok: false},
		{name: "DNS name, matching name", dns: []string{"localhost"}, host: "localhost", ok: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ca := newTestCA(t)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("ok"))
			}))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, tt.dns, tt.ips)}}
			srv.StartTLS()
			t.Cleanup(srv.Close)

			raw := srv.URL
			if tt.host != "" {
				raw = strings.Replace(raw, "127.0.0.1", tt.host, 1)
			}
			var asked atomic.Int32
			tr := &Trust{URL: openURL(t, raw), Provider: fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
				asked.Add(1)
				return false, nil
			})}
			c := newTestClient(t, Config{TLSConfig: &tls.Config{RootCAs: ca.pool}, Trust: tr, RetryTimeout: -1})
			_, _, err := do(t, c, newReq(t, "GET", raw, ""))
			if tt.ok {
				if err != nil || asked.Load() != 0 {
					t.Fatalf("err = %v, provider asked %d times, want success without asking", err, asked.Load())
				}
				return
			}
			if err == nil {
				t.Fatal("certificate for another name accepted")
			}
			if asked.Load() != 1 {
				t.Errorf("provider asked %d times, want 1", asked.Load())
			}
		})
	}
}

func TestTLSUnknownHostFallsThrough(t *testing.T) {
	t.Parallel()
	// A Trust whose URL has a DNS name, with a connection without SNI, must
	// not skip the name check.
	tr := &Trust{URL: &url.URL{Scheme: "https", Host: "nas.local"}}
	if _, err := tr.verifyHost(tls.ConnectionState{}); err == nil {
		t.Fatal("verifyHost without SNI and with a DNS URL host succeeded")
	}
}
