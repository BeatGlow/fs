package ftp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

func TestTLSModes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		opts       ftptest.Options
		scheme     string
		q          string
		wantSecure bool
		wantErr    error
	}{
		{name: "prefer upgrades", opts: ftptest.Options{TLS: ftptest.TLSExplicit}, scheme: "ftp", wantSecure: true},
		{name: "prefer stays plain", scheme: "ftp"},
		{name: "explicit", opts: ftptest.Options{TLS: ftptest.TLSExplicit, RequireReuse: true}, scheme: "ftp", q: "tls=explicit", wantSecure: true},
		{name: "required", opts: ftptest.Options{TLS: ftptest.TLSExplicit}, scheme: "ftp", q: "tls=required", wantSecure: true},
		{name: "explicit refused", scheme: "ftp", q: "tls=explicit", wantErr: ErrNoTLS},
		{name: "prefer, AUTH refused", opts: ftptest.Options{TLS: ftptest.TLSExplicit, Fault: refuseAUTH}, scheme: "ftp"},
		{name: "explicit, AUTH refused", opts: ftptest.Options{TLS: ftptest.TLSExplicit, Fault: refuseAUTH}, scheme: "ftp", q: "tls=explicit", wantErr: ErrNoTLS},
		{name: "none ignores AUTH", opts: ftptest.Options{TLS: ftptest.TLSExplicit}, scheme: "ftp", q: "tls=none"},
		{name: "implicit", opts: ftptest.Options{TLS: ftptest.TLSImplicit, RequireReuse: true}, scheme: "ftps", wantSecure: true},
		{name: "tls 1.2 cap", opts: ftptest.Options{TLS: ftptest.TLSExplicit, RequireReuse: true}, scheme: "ftp", q: "tls=explicit&tlsmax=1.2", wantSecure: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &tc.opts)
			f, err := Dial(context.Background(), urlFor(srv, tc.scheme, "/", tc.q), WithTLSConfig(tlsFor(srv)))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("Dial error = %v, want %v", err, tc.wantErr)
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
			if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
				t.Errorf("ReadFile = %q, %v", got, err)
			}
			total, resumed := srv.DataConns()
			if tc.wantSecure && resumed != total {
				t.Errorf("%d of %d data connections resumed the TLS session, want all", resumed, total)
			}
			if !tc.wantSecure && resumed != 0 {
				t.Errorf("%d data connections used TLS, want none", resumed)
			}
		})
	}
}

// refuseAUTH answers AUTH like a pure-ftpd that lists AUTH TLS in FEAT but
// runs without TLS.
func refuseAUTH(cmd, _ string) *ftptest.Fault {
	if cmd == "AUTH" {
		return &ftptest.Fault{Reply: "500 This security scheme is not implemented"}
	}
	return nil
}

func TestTLSVerification(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{TLS: ftptest.TLSExplicit})
	u := urlFor(srv, "ftp", "/", "tls=explicit")
	// No trust in the self-signed certificate: the handshake fails.
	if _, err := Dial(context.Background(), u); err == nil {
		t.Fatal("Dial with an untrusted certificate succeeded")
	}
	// fs.WithRootCAs trusts it.
	f, err := Dial(context.Background(), u, fs.WithRootCAs(srv.RootCAs))
	if err != nil {
		t.Fatalf("Dial with WithRootCAs: %v", err)
	}
	_ = f.Close()
	// A trust provider accepts it after normal verification fails.
	var asked int
	prov := trustingCreds{trust: func(req fs.TrustRequest) bool { asked++; return req.Type == "x509" }}
	f, err = Dial(context.Background(), u, fs.WithCredentials(prov))
	if err != nil {
		t.Fatalf("Dial with a trust provider: %v", err)
	}
	if _, err := f.ReadFile("hello.txt"); err != nil {
		t.Errorf("ReadFile: %v", err)
	}
	_ = f.Close()
	if asked == 0 {
		t.Error("the trust provider was not asked")
	}
}

// TestPlainFallback: in the default mode an anonymous login goes on in
// plain text when TLS fails, on the control connection (a certificate that
// doesn't verify) or on data connections (a firewall that blocks them).
// A password login, and tls=explicit, never do.
func TestPlainFallback(t *testing.T) {
	t.Parallel()
	users := map[string]string{"alice": "secret"}
	tests := []struct {
		name    string
		opts    ftptest.Options
		user    bool
		q       string
		trusted bool
		wantErr bool
	}{
		{name: "anonymous, bad certificate", opts: ftptest.Options{TLS: ftptest.TLSExplicit}},
		{name: "anonymous, blocked TLS data", opts: ftptest.Options{TLS: ftptest.TLSExplicit, BlockProtectedData: true}, trusted: true},
		{name: "password, bad certificate", opts: ftptest.Options{TLS: ftptest.TLSExplicit, Users: users}, user: true, wantErr: true},
		{name: "password, blocked TLS data", opts: ftptest.Options{TLS: ftptest.TLSExplicit, Users: users, BlockProtectedData: true},
			user: true, trusted: true, wantErr: true},
		{name: "explicit, bad certificate", opts: ftptest.Options{TLS: ftptest.TLSExplicit}, q: "tls=explicit", wantErr: true},
		{name: "explicit, blocked TLS data", opts: ftptest.Options{TLS: ftptest.TLSExplicit, BlockProtectedData: true},
			q: "tls=explicit", trusted: true, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := memStart(t, testTree(), &tc.opts)
				u := urlFor(srv, "ftp", "/", tc.q)
				if tc.user {
					u = userURL(srv, "alice", "secret", tc.q)
				}
				var log bytes.Buffer
				var mu sync.Mutex
				opts := []fs.OpenOption{
					dial,
					WithTimeouts(0, 0, 0, 2*time.Second),
					fs.WithLogger(slog.New(slog.NewTextHandler(&lockedWriter{w: &log, mu: &mu}, nil))),
				}
				if tc.trusted {
					opts = append(opts, fs.WithRootCAs(srv.RootCAs))
				}
				f, err := Dial(context.Background(), u, opts...)
				if err == nil {
					defer func() { _ = f.Close() }()
					var got []byte
					if got, err = f.ReadFile("hello.txt"); err == nil && string(got) != "hello, world\n" {
						t.Errorf("ReadFile = %q", got)
					}
				}
				if tc.wantErr {
					if err == nil {
						t.Error("fell back to plain text")
					}
					return
				}
				if err != nil {
					t.Fatalf("no fallback: %v", err)
				}
				if _, err := f.ReadFile("music/a.flac"); err != nil {
					t.Errorf("second read: %v", err)
				}
				mu.Lock()
				defer mu.Unlock()
				if n := strings.Count(log.String(), "going on in plain text"); n != 1 {
					t.Errorf("%d fallback warnings, want 1:\n%s", n, log.String())
				}
			})
		})
	}
}

type trustingCreds struct {
	trust func(fs.TrustRequest) bool
}

func (trustingCreds) Credentials(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
	return fs.Credentials{}, fs.ErrNoCredentials
}

func (c trustingCreds) Trust(_ context.Context, req fs.TrustRequest) (bool, error) {
	return c.trust(req), nil
}

func TestTLSConfigKept(t *testing.T) {
	t.Parallel()
	// The caller asks for TLS 1.0; config() must raise it to 1.2.
	o := Options{TLSConfig: &tls.Config{ServerName: "other", MinVersion: tls.VersionTLS10}, TLSMaxVersion: tls.VersionTLS12} //nolint:gosec // on purpose
	c := tlsRoots{}.config(o, "host")
	if c.ServerName != "other" || c.MinVersion != tls.VersionTLS12 || c.MaxVersion != tls.VersionTLS12 {
		t.Errorf("config() = ServerName %q, Min %x, Max %x", c.ServerName, c.MinVersion, c.MaxVersion)
	}
	if o.TLSConfig.MinVersion != tls.VersionTLS10 {
		t.Error("config() changed the caller's tls.Config")
	}
	if c := (tlsRoots{}).config(Options{}, "host"); c.ServerName != "host" {
		t.Errorf("config() ServerName = %q, want host", c.ServerName)
	}
}
