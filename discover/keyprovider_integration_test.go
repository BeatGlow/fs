//go:build integration

package discover_test

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover"
	"github.com/BeatGlow/fs/sftp"
)

// TestDiscoverComposeKeyProvider discovers the SFTP service of
// test/integration/discover/compose.yml and logs in with a key from a
// [fs.KeyProvider]. The password path of the same helper fails the test, so a
// silent fall back to the password cannot pass. It is skipped unless
// DISCOVER_TEST=1; DISCOVER_TEST_KEY names the private key (compose.yml mounts
// test/integration/sftp/keys at /keys).
func TestDiscoverComposeKeyProvider(t *testing.T) {
	if os.Getenv("DISCOVER_TEST") != "1" {
		t.Skip("set DISCOVER_TEST=1 and run through make discover-integration")
	}
	keyFile := os.Getenv("DISCOVER_TEST_KEY")
	if keyFile == "" {
		t.Skip("DISCOVER_TEST_KEY is not set")
	}
	pem, err := os.ReadFile(keyFile) //nolint:gosec // the path comes from the test environment
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	var (
		keyCalls      atomic.Int32
		passwordCalls atomic.Int32
		mu            sync.Mutex
		keyURLs       []*url.URL
	)
	helper := fs.NewHelper(fs.Helper{
		Credentials: func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
			passwordCalls.Add(1)
			t.Errorf("password requested for %s (realm %q, attempt %d); the key should have been enough", req.URL, req.Realm, req.Attempt)
			return fs.Credentials{}, fs.ErrNoCredentials
		},
		Keys: func(_ context.Context, u *url.URL) ([]fs.Key, error) {
			keyCalls.Add(1)
			mu.Lock()
			keyURLs = append(keyURLs, u)
			mu.Unlock()
			return []fs.Key{{PEM: pem}}, nil
		},
		Trust: func(context.Context, fs.TrustRequest) (bool, error) { return true, nil },
	})
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	servers, err := discover.Scan(ctx, 8*time.Second,
		fs.WithCredentials(helper),
		discover.WithDiscoveredCredentials(),
		discover.WithOpenOptions(sftp.WithKnownHosts(knownHosts)),
	)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	t.Cleanup(func() {
		for _, s := range servers {
			_ = s.Close()
		}
	})

	var srv *discover.Server
	for _, s := range servers {
		if s.Type() == "sftp" && s.Info().Name == "Test SFTP" {
			srv = s
		}
	}
	if srv == nil {
		t.Fatal(`no sftp server named "Test SFTP"`)
	}
	got, err := srv.ReadFileContext(ctx, "hello.txt")
	if err != nil {
		t.Fatalf("ReadFile through a KeyProvider login: %v", err)
	}
	if string(got) != "hello, world\n" {
		t.Errorf("content = %q, want %q", got, "hello, world\n")
	}
	if n := keyCalls.Load(); n == 0 {
		t.Error("the KeyProvider was never asked")
	}
	if n := passwordCalls.Load(); n != 0 {
		t.Errorf("password path called %d times", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(keyURLs) > 0 && (keyURLs[0].Scheme != "sftp" || keyURLs[0].User.Username() != "test") {
		t.Errorf("Keys URL = %s, want sftp://test@...", keyURLs[0])
	}
}
