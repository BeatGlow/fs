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

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
)

func TestTLSTrust(t *testing.T) {
	t.Parallel()
	srv := idxtest.NewTLS(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	ctx := context.Background()
	leaf := srv.Certificate()
	fp := pfs.Fingerprint(leaf.Raw)
	retry := http.WithRetryTimeout(-1)

	t.Run("untrusted fails", func(t *testing.T) {
		t.Parallel()
		var unknown x509.UnknownAuthorityError
		if _, err := pfs.Open(ctx, srv.URL+"/", retry); !errors.As(err, &unknown) {
			t.Errorf("error = %v, want unknown authority", err)
		}
	})
	t.Run("pin", func(t *testing.T) {
		t.Parallel()
		f, err := pfs.Open(ctx, srv.URL+"/", retry, pfs.TrustFingerprints(fp))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.(*http.FS).Close()
	})
	t.Run("wrong pin fails", func(t *testing.T) {
		t.Parallel()
		if _, err := pfs.Open(ctx, srv.URL+"/", retry, pfs.TrustFingerprints(pfs.Fingerprint([]byte("x")))); err == nil {
			t.Error("wrong pin accepted")
		}
	})
	t.Run("trust provider", func(t *testing.T) {
		t.Parallel()
		var got pfs.TrustRequest
		var calls atomic.Int32
		helper := pfs.NewHelper(pfs.Helper{Trust: func(_ context.Context, r pfs.TrustRequest) (bool, error) {
			calls.Add(1)
			got = r
			return true, nil
		}})
		f, err := pfs.Open(ctx, "https://user:pw@"+srv.Listener.Addr().String()+"/", retry, pfs.WithCredentials(helper))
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
		helper := pfs.NewHelper(pfs.Helper{Trust: func(context.Context, pfs.TrustRequest) (bool, error) { return false, nil }})
		if _, err := pfs.Open(ctx, srv.URL+"/", retry, pfs.WithCredentials(helper)); err == nil {
			t.Error("declined certificate accepted")
		}
	})
	t.Run("root CAs", func(t *testing.T) {
		t.Parallel()
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		asked := false
		helper := pfs.NewHelper(pfs.Helper{Trust: func(context.Context, pfs.TrustRequest) (bool, error) { asked = true; return false, nil }})
		f, err := pfs.Open(ctx, srv.URL+"/", retry, pfs.WithRootCAs(pool), pfs.WithCredentials(helper))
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
		f, err := pfs.Open(ctx, srv.URL+"/", retry, pfs.WithRootCAFiles(path))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.(*http.FS).Close()
		if _, err := pfs.Open(ctx, srv.URL+"/", pfs.WithRootCAFiles(path+".missing")); !errors.Is(err, pfs.ErrNotExist) {
			t.Errorf("missing CA file error = %v, want ErrNotExist", err)
		}
	})
}
