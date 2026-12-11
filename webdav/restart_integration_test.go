//go:build integration

package webdav_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	gofs "io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/BeatGlow/fs/webdav"
)

// TestRestartMidRead restarts the Apache container while a file is half read.
// doc.go promises that a read whose connection dies is retried from where it
// stopped with the same If-Range, so the rest of the file arrives with the
// same checksum, and that the FS stays usable afterwards.
//
// It needs its own container (WEBDAV_TEST_RESTART_CONTAINER, serving
// WEBDAV_TEST_RESTART_URL) whose tree survives the restart unchanged; see
// test/integration/webdav-restart. It must not run in parallel with anything
// that uses that container.
func TestRestartMidRead(t *testing.T) {
	rawURL := serverURL(t, "WEBDAV_TEST_RESTART_URL")
	container := os.Getenv("WEBDAV_TEST_RESTART_CONTAINER")
	if container == "" {
		t.Skip("WEBDAV_TEST_RESTART_CONTAINER is not set; see test/integration/README.md")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	f := dial(t, "WEBDAV_TEST_RESTART_URL", &webdav.Options{
		ReadAheadBytes: 256 << 10,
		RetryTimeout:   30 * time.Second,
	})
	want := bigHash(t, f)
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()

	h := sha256.New()
	const firstPart = 1 << 20
	if _, err := io.CopyN(h, file, firstPart); err != nil {
		t.Fatalf("read before the restart: %v", err)
	}

	//nolint:gosec // the container name comes from the test environment
	if out, err := exec.CommandContext(ctx, "docker", "restart", "-t", "1", container).CombinedOutput(); err != nil {
		t.Fatalf("docker restart: %v: %s", err, out)
	}
	// A refused connection is not a reset one, and the client does not retry it,
	// so give Apache the time to listen again. The test is about the read, not
	// about how fast the server starts.
	waitListening(ctx, t, u.Host)

	n, err := io.Copy(h, file)
	if err != nil {
		t.Fatalf("read after the restart: %v", err)
	}
	if n != bigSize-firstPart {
		t.Errorf("read %d bytes after the restart, want %d", n, bigSize-firstPart)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("sha256 %s, want %s", got, want)
	}

	// The open file still answers positioned reads with the old validator.
	buf := make([]byte, 4096)
	if _, err := file.(io.ReaderAt).ReadAt(buf, 12345); err != nil {
		t.Errorf("ReadAt after the restart: %v", err)
	}

	t.Run("new Open", func(t *testing.T) {
		b, err := f.ReadFile("hello.txt")
		if err != nil || string(b) != "hello, world\n" {
			t.Errorf("ReadFile = %q, %v", b, err)
		}
		again, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = again.Close() }()
		head := make([]byte, 64)
		if _, err := io.ReadFull(again, head); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ReadDir", func(t *testing.T) {
		ents, err := f.ReadDir("many")
		if err != nil || len(ents) != 1500 {
			t.Errorf("many: %d entries, %v", len(ents), err)
		}
		// Not the root: /dav/ holds only symlinks into the tree, which
		// mod_dav_fs leaves out of a listing.
		sub, err := f.ReadDir("dir")
		if err != nil || len(sub) == 0 {
			t.Errorf("dir: %d entries, %v", len(sub), err)
		}
	})
	t.Run("Stat", func(t *testing.T) {
		fi, err := f.Stat("big.bin")
		if err != nil || fi.Size() != bigSize {
			t.Errorf("Stat = %v, %v", fi, err)
		}
		if _, err := f.Stat("nope"); !errors.Is(err, gofs.ErrNotExist) {
			t.Errorf("missing: %v", err)
		}
	})
}

// waitListening polls addr until a TCP connection succeeds or ctx ends.
func waitListening(ctx context.Context, t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var d net.Dialer
	for {
		c, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			t.Fatalf("%s did not listen again after the restart: %v", addr, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
