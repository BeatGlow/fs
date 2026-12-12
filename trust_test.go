package fs

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestFingerprintMatchesSSHKeygen(t *testing.T) {
	t.Parallel()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	// The literal is what ssh-keygen -l prints for this key.
	const want = "SHA256:lbmsoA0yIEcEiVDRnMWuzm+nV+3ZEEpVIURqFoeSspg"
	if got := Fingerprint(pub.Marshal()); got != want {
		t.Errorf("Fingerprint = %q, want %q", got, want)
	}
	if got := ssh.FingerprintSHA256(pub); got != want {
		t.Errorf("x/crypto/ssh fingerprint = %q, want %q", got, want)
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	t.Parallel()
	const fp = "SHA256:lbmsoA0yIEcEiVDRnMWuzm+nV+3ZEEpVIURqFoeSspg"
	tests := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{fp, fp, true},
		{" " + fp + "\n", fp, true},
		{strings.TrimPrefix(fp, "SHA256:"), fp, true},
		{fp + "=", fp, true},
		{"SHA256:short", "", false},
		{"", "", false},
		{"MD5:aa:bb", "", false},
	}
	for _, tt := range tests {
		got, ok := NormalizeFingerprint(tt.in)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("NormalizeFingerprint(%q) = %q, %v, want %q, %v", tt.in, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestTrustFingerprintsOption(t *testing.T) {
	t.Parallel()
	const fp = "SHA256:lbmsoA0yIEcEiVDRnMWuzm+nV+3ZEEpVIURqFoeSspg"
	cfg, err := NewOpenConfig("x", TrustFingerprints(fp+"=", "garbage"), TrustFingerprints(fp))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.TrustedFingerprints()
	if len(got) != 2 || got[0] != fp || got[1] != fp {
		t.Errorf("TrustedFingerprints() = %v, want the valid pin twice", got)
	}
	got[0] = "x"
	if cfg.TrustedFingerprints()[0] != fp {
		t.Error("TrustedFingerprints returns the internal slice")
	}
}

func TestRequestURL(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"smb://DOM;alice:secret@nas/music#frag", "smb://DOM;alice@nas/music"},
		{"https://bob:p%40ss@host:8443/a?x=1", "https://bob@host:8443/a?x=1"},
		{"sftp://host/path", "sftp://host/path"},
		{"http://:onlypw@host/", "http://host/"},
	}
	for _, tt := range tests {
		u, err := url.Parse(tt.in)
		if err != nil {
			t.Fatal(err)
		}
		got := RequestURL(u)
		if got.String() != tt.want {
			t.Errorf("RequestURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if _, has := got.User.Password(); has {
			t.Errorf("RequestURL(%q) kept a password", tt.in)
		}
		if strings.Contains(got.String(), "secret") || strings.Contains(got.String(), "p%40ss") {
			t.Errorf("RequestURL(%q) leaks the password: %s", tt.in, got)
		}
	}
	if _, has := mustParse(t, "http://u:pw@h/").User.Password(); !has {
		t.Error("RequestURL modified its argument")
	}
	if RequestURL(nil) != nil {
		t.Error("RequestURL(nil) != nil")
	}
}

func mustParse(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestNewHelperAdvertisesOnlyWhatItServes(t *testing.T) {
	t.Parallel()
	creds := func(context.Context, CredentialRequest) (Credentials, error) { return Credentials{Username: "u"}, nil }
	keys := func(context.Context, *url.URL) ([]Key, error) { return []Key{{PEM: []byte("k")}}, nil }
	trust := func(context.Context, TrustRequest) (bool, error) { return true, nil }
	result := func(context.Context, CredentialRequest, bool) {}
	tests := []struct {
		name         string
		h            Helper
		wantKeys     bool
		wantTrust    bool
		wantResult   bool
		wantUsername string
	}{
		{"credentials only", Helper{Credentials: creds}, false, false, false, "u"},
		{"keys", Helper{Credentials: creds, Keys: keys}, true, false, false, "u"},
		{"trust", Helper{Credentials: creds, Trust: trust}, false, true, false, "u"},
		{"result", Helper{Credentials: creds, Result: result}, false, false, true, "u"},
		{"keys and trust", Helper{Credentials: creds, Keys: keys, Trust: trust}, true, true, false, "u"},
		{"keys and result", Helper{Credentials: creds, Keys: keys, Result: result}, true, false, true, "u"},
		{"trust and result", Helper{Credentials: creds, Trust: trust, Result: result}, false, true, true, "u"},
		{"all", Helper{Credentials: creds, Keys: keys, Trust: trust, Result: result}, true, true, true, "u"},
		{"no credentials func", Helper{Trust: trust}, false, true, false, ""},
		{"empty", Helper{}, false, false, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := NewHelper(tt.h)
			_, isKeys := p.(KeyProvider)
			_, isTrust := p.(TrustProvider)
			_, isResult := p.(CredentialObserver)
			if isKeys != tt.wantKeys || isTrust != tt.wantTrust || isResult != tt.wantResult {
				t.Errorf("KeyProvider = %v, TrustProvider = %v, CredentialObserver = %v, want %v, %v, %v",
					isKeys, isTrust, isResult, tt.wantKeys, tt.wantTrust, tt.wantResult)
			}
			c, err := p.Credentials(context.Background(), CredentialRequest{Attempt: 1})
			if tt.wantUsername == "" {
				if !errors.Is(err, ErrNoCredentials) {
					t.Errorf("Credentials error = %v, want ErrNoCredentials", err)
				}
			} else if err != nil || c.Username != tt.wantUsername {
				t.Errorf("Credentials = %v, %v", c, err)
			}
			if kp, ok := p.(KeyProvider); ok {
				if ks, err := kp.Keys(context.Background(), nil); err != nil || len(ks) != 1 {
					t.Errorf("Keys = %v, %v", ks, err)
				}
			}
			if tp, ok := p.(TrustProvider); ok {
				if ok, err := tp.Trust(context.Background(), TrustRequest{}); err != nil || !ok {
					t.Errorf("Trust = %v, %v", ok, err)
				}
			}
		})
	}
}

func TestStaticKeysCopies(t *testing.T) {
	t.Parallel()
	in := []Key{{PEM: []byte("a")}, {PEM: []byte("b")}}
	p := StaticKeys(in...)
	in[0] = Key{PEM: []byte("changed")}
	got, err := p.Keys(context.Background(), mustParse(t, "sftp://h/"))
	if err != nil || len(got) != 2 || string(got[0].PEM) != "a" {
		t.Fatalf("Keys = %v, %v", got, err)
	}
	got[1] = Key{}
	again, _ := p.Keys(context.Background(), nil)
	if string(again[1].PEM) != "b" {
		t.Error("Keys returns the internal slice")
	}
}

func TestWithRootCAs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(good, testCAPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := NewOpenConfig("x")
	if err != nil || cfg.RootCAs() != nil {
		t.Fatalf("default RootCAs = %v, %v, want nil", cfg.RootCAs(), err)
	}
	cfg, err = NewOpenConfig("x", WithRootCAFiles(good))
	if err != nil || cfg.RootCAs() == nil || len(cfg.RootCAs().Subjects()) != 1 { //nolint:staticcheck // counting entries of a pool we built
		t.Fatalf("WithRootCAFiles: pool %v, err %v", cfg.RootCAs(), err)
	}
	if _, err := NewOpenConfig("x", WithRootCAFiles(filepath.Join(dir, "missing.pem"))); !errors.Is(err, ErrNotExist) {
		t.Errorf("missing file error = %v, want ErrNotExist", err)
	}
	if _, err := NewOpenConfig("x", WithRootCAFiles(bad)); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad file error = %v, want ErrInvalid", err)
	}
	// An error is kept even when later options are fine.
	if _, err := NewOpenConfig("x", WithRootCAFiles(bad), WithRootCAFiles(good)); err == nil {
		t.Error("error from an earlier option was dropped")
	}
	// A pool from WithRootCAs is extended, not changed, by files.
	pool := cfg.RootCAs()
	cfg2, err := NewOpenConfig("x", WithRootCAs(pool), WithRootCAFiles(good))
	if err != nil || cfg2.RootCAs() == pool {
		t.Errorf("WithRootCAFiles modified the caller's pool: %v", err)
	}
	cfg3, _ := NewOpenConfig("x", WithRootCAs(pool), WithRootCAs(nil))
	if cfg3.RootCAs() != nil {
		t.Error("WithRootCAs(nil) did not restore the system roots")
	}
}

// testCAPEM returns a self-signed CA certificate in PEM form.
func testCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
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
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestNewHelperResultCallsClosure(t *testing.T) {
	t.Parallel()
	var got []bool
	p := NewHelper(Helper{Result: func(_ context.Context, req CredentialRequest, accepted bool) {
		if req.Attempt != 2 {
			t.Errorf("Attempt = %d, want 2", req.Attempt)
		}
		got = append(got, accepted)
	}})
	o, ok := p.(CredentialObserver)
	if !ok {
		t.Fatal("NewHelper with Result is not a CredentialObserver")
	}
	o.CredentialResult(context.Background(), CredentialRequest{Attempt: 2}, false)
	o.CredentialResult(context.Background(), CredentialRequest{Attempt: 2}, true)
	if len(got) != 2 || got[0] || !got[1] {
		t.Errorf("results = %v, want [false true]", got)
	}
}
