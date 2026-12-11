//go:build integration

package discover_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover"
	_ "github.com/BeatGlow/fs/ftp"
	_ "github.com/BeatGlow/fs/nfs"
	"github.com/BeatGlow/fs/sftp"
	_ "github.com/BeatGlow/fs/upnp"
	_ "github.com/BeatGlow/fs/webdav"
)

// TestDiscoverCompose runs inside the Docker network of
// test/integration/discover/compose.yml, next to the advertisers. It is
// skipped unless DISCOVER_TEST=1. DISCOVER_TEST_WSD=1 and
// DISCOVER_TEST_NETBIOS=1 turn on the WS-Discovery and NetBIOS checks.
func TestDiscoverCompose(t *testing.T) {
	if os.Getenv("DISCOVER_TEST") != "1" {
		t.Skip("set DISCOVER_TEST=1 and run through make discover-integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var (
		mu     sync.Mutex
		trusts []pfs.TrustRequest
	)
	helper := pfs.NewHelper(pfs.Helper{
		Credentials: func(context.Context, pfs.CredentialRequest) (pfs.Credentials, error) {
			return pfs.Credentials{Username: "test", Password: "test"}, nil
		},
		Trust: func(_ context.Context, req pfs.TrustRequest) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			trusts = append(trusts, req)
			return true, nil
		},
	})
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	opts := []pfs.OpenOption{
		pfs.WithCredentials(helper),
		discover.WithOpenOptions(sftp.WithKnownHosts(knownHosts)),
	}

	if os.Getenv("DISCOVER_TEST_DEBUG") == "1" {
		opts = append(opts, pfs.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	}

	servers, err := discover.Scan(ctx, 8*time.Second, opts...)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	t.Cleanup(func() {
		for _, s := range servers {
			s.Close()
		}
	})
	for _, s := range servers {
		i := s.Info()
		t.Logf("found %-8s %-14q %s sources=%v", s.Type(), i.Name, s.URL(), i.Sources)
	}

	find := func(typ, name string) *discover.Server {
		for _, s := range servers {
			if s.Type() == typ && s.Info().Name == name {
				return s
			}
		}
		return nil
	}

	cases := []struct {
		typ, name, url string
		supported      bool
	}{
		{"nfs", "Test NFS", "nfs://nfs.local/export", true},
		{"webdav", "Test WebDAV", "webdav://dav.local/dav/", true},
		{"sftp", "Test SFTP", "sftp://test@sftp.local/home/test/export", true},
		{"ftp", "Test FTP", "ftp://ftp.local/", true},
		{"smb", "Fake SMB", "smb://fakesmb.local/", false},
	}
	for _, c := range cases {
		t.Run("found/"+c.typ, func(t *testing.T) {
			s := find(c.typ, c.name)
			if s == nil {
				t.Fatalf("no %s server named %q", c.typ, c.name)
			}
			if got := s.URL().String(); got != c.url {
				t.Errorf("URL = %q, want %q", got, c.url)
			}
			if got := s.Supported(); got != c.supported {
				t.Errorf("Supported = %v, want %v", got, c.supported)
			}
		})
	}

	t.Run("found/upnp", func(t *testing.T) {
		s := find("upnp", "Test DLNA")
		if s == nil {
			t.Fatal(`no upnp server named "Test DLNA"`)
		}
		if !s.Supported() {
			t.Fatal("upnp is registered but the server reports unsupported")
		}
		if got := s.URL().Query().Get("desc"); got != "/rootDesc.xml" {
			t.Errorf("URL %s: desc = %q, want /rootDesc.xml", s.URL(), got)
		}
		ents, err := s.ReadDirContext(ctx, ".")
		if err != nil {
			t.Fatalf("ReadDir on the discovered MiniDLNA: %v", err)
		}
		if len(ents) == 0 {
			t.Error("the discovered MiniDLNA lists no containers")
		}
		// The image holds one small WAV-like file under Music.
		var wav string
		err = pfs.WalkDir(s, ".", func(name string, d pfs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), "silence") {
				wav = name
				return pfs.SkipAll
			}
			return err
		})
		if err != nil || wav == "" {
			t.Fatalf("no silence.wav on the MiniDLNA server (walk error %v)", err)
		}
		b, err := s.ReadFileContext(ctx, wav)
		if err != nil || len(b) < 768 || string(b[:4]) != "RIFF" {
			t.Fatalf("ReadFile(%q) = %d bytes, %v", wav, len(b), err)
		}
		if fi, err := s.StatContext(ctx, wav); err != nil || fi.Size() != int64(len(b)) {
			t.Errorf("Stat(%q) size = %v, %v; ReadFile read %d bytes", wav, fi, err, len(b))
		}
		f, err := s.OpenContext(ctx, wav)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		tail := make([]byte, 12)
		off := int64(len(b) - len(tail))
		if _, err := f.ReadAtContext(ctx, tail, off); err != nil || string(tail) != string(b[off:]) {
			t.Errorf("ReadAt(%d) = %q, %v", off, tail, err)
		}
	})

	t.Run("smb unsupported", func(t *testing.T) {
		s := find("smb", "Fake SMB")
		if s == nil {
			t.Skip("smb server not found")
		}
		_, err := s.ReadDir(".")
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("ReadDir error = %v, want ErrUnsupported", err)
		}
	})

	sourceCheck := func(env, src, name string) {
		t.Run("source/"+src, func(t *testing.T) {
			if os.Getenv(env) != "1" {
				t.Skipf("%s not set", env)
			}
			for _, s := range servers {
				i := s.Info()
				if s.Type() != "smb" || !strings.EqualFold(i.Name, name) {
					continue
				}
				for _, got := range i.Sources {
					if string(got) == src {
						return
					}
				}
			}
			t.Errorf("no smb server %q seen by %s", name, src)
		})
	}
	sourceCheck("DISCOVER_TEST_WSD", "wsd", "FAKESMB")
	sourceCheck("DISCOVER_TEST_NETBIOS", "netbios", "FAKENB")

	nb, err := discover.Open(ctx, opts...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer nb.Close()
	entries := map[string]string{}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && len(entries) < 4 {
		list, err := nb.ReadDir(".")
		if err != nil {
			t.Fatalf("ReadDir root: %v", err)
		}
		for _, e := range list {
			for _, k := range []string{"nfs", "webdav", "sftp", "ftp"} {
				if strings.HasSuffix(e.Name(), " ("+k+")") {
					entries[k] = e.Name()
				}
			}
		}
		if len(entries) < 4 {
			time.Sleep(500 * time.Millisecond)
		}
	}

	for _, k := range []string{"nfs", "webdav", "sftp", "ftp"} {
		t.Run("read/"+k, func(t *testing.T) {
			e, ok := entries[k]
			if !ok {
				t.Fatalf("no %s entry in the neighbourhood", k)
			}
			rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
			defer rcancel()
			got, err := nb.ReadFileContext(rctx, e+"/hello.txt")
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if string(got) != "hello, world\n" {
				t.Errorf("content = %q", got)
			}
		})
	}

	t.Run("sftp trust", func(t *testing.T) {
		mu.Lock()
		defer mu.Unlock()
		if len(trusts) == 0 {
			t.Fatal("trust provider was not asked about the SFTP host key")
		}
		r := trusts[0]
		if !strings.HasPrefix(r.Type, "ssh-") && !strings.HasPrefix(r.Type, "ecdsa-") {
			t.Errorf("Type = %q, want an SSH key type", r.Type)
		}
		if !strings.HasPrefix(r.Fingerprint, "SHA256:") {
			t.Errorf("Fingerprint = %q, want SHA256:...", r.Fingerprint)
		}
		if r.Changed {
			t.Error("Changed set for a first connection")
		}
	})
}
