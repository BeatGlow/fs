package http_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
)

func TestTLSTrust(t *testing.T) {
	t.Parallel()
	srv := idxtest.NewTLS(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	ctx := context.Background()
	leaf := srv.Certificate()
	fp := fs.Fingerprint(leaf.Raw)
	retry := http.WithRetryTimeout(-1)

	t.Run("untrusted fails", func(t *testing.T) {
		t.Parallel()
		var unknown x509.UnknownAuthorityError
		_, err := fs.Open(ctx, srv.URL+"/", retry)
		if !errors.As(err, &unknown) {
			t.Errorf("error = %v, want unknown authority", err)
		}
		if fs.Classify(err) != fs.ClassTrust {
			t.Errorf("class = %v, want trust", fs.Classify(err))
		}
	})
	t.Run("pin", func(t *testing.T) {
		t.Parallel()
		f, err := fs.Open(ctx, srv.URL+"/", retry, fs.TrustFingerprints(fp))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.(*http.FS).Close()
	})
	t.Run("wrong pin fails", func(t *testing.T) {
		t.Parallel()
		if _, err := fs.Open(ctx, srv.URL+"/", retry, fs.TrustFingerprints(fs.Fingerprint([]byte("x")))); err == nil {
			t.Error("wrong pin accepted")
		}
	})
	t.Run("trust provider", func(t *testing.T) {
		t.Parallel()
		var got fs.TrustRequest
		var calls atomic.Int32
		helper := fs.NewHelper(fs.Helper{Trust: func(_ context.Context, r fs.TrustRequest) (bool, error) {
			calls.Add(1)
			got = r
			return true, nil
		}})
		f, err := fs.Open(ctx, "https://user:pw@"+srv.Listener.Addr().String()+"/", retry, fs.WithCredentials(helper))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.(*http.FS).Close()
		if calls.Load() != 1 || got.Type != "x509" || got.Fingerprint != fp || got.URL.User.Username() != "user" {
			t.Errorf("calls %d, request %+v", calls.Load(), got)
		}
		if _, has := got.URL.User.Password(); has {
			t.Error("trust request URL carries the password")
		}
	})
	t.Run("trust provider declines", func(t *testing.T) {
		t.Parallel()
		helper := fs.NewHelper(fs.Helper{Trust: func(context.Context, fs.TrustRequest) (bool, error) { return false, nil }})
		_, err := fs.Open(ctx, srv.URL+"/", retry, fs.WithCredentials(helper))
		if !errors.Is(err, fs.ErrUntrusted) || fs.Classify(err) != fs.ClassTrust {
			t.Errorf("declined certificate: err = %v, class %v", err, fs.Classify(err))
		}
	})
	t.Run("root CAs", func(t *testing.T) {
		t.Parallel()
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		asked := false
		helper := fs.NewHelper(fs.Helper{Trust: func(context.Context, fs.TrustRequest) (bool, error) { asked = true; return false, nil }})
		f, err := fs.Open(ctx, srv.URL+"/", retry, fs.WithRootCAs(pool), fs.WithCredentials(helper))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.(*http.FS).Close()
		if asked {
			t.Error("trust provider asked although the roots verify the server")
		}
	})
	t.Run("root CA files", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := fs.Open(ctx, srv.URL+"/", retry, fs.WithRootCAFiles(path))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.(*http.FS).Close()
		if _, err := fs.Open(ctx, srv.URL+"/", fs.WithRootCAFiles(path+".missing")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("missing CA file error = %v, want ErrNotExist", err)
		}
	})
}
