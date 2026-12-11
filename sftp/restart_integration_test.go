//go:build integration

package sftp_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	gofs "io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp"
)

// restartContainer returns the name of the container to restart, or skips.
func restartContainer(t *testing.T) string {
	t.Helper()
	name := os.Getenv("SFTP_TEST_RESTART_CONTAINER")
	if name == "" {
		t.Skip("SFTP_TEST_RESTART_CONTAINER is not set")
	}
	return name
}

// TestIntegrationRestartMidRead restarts sshd halfway through a sequential
// read. The package promises that an operation dials again and that an open
// file opens itself again on the new connection, so the read must go on from
// the offset where it stopped and give the right checksum. The file system must
// stay usable for new opens. It must not run in parallel: it owns the
// container.
func TestIntegrationRestartMidRead(t *testing.T) {
	name := restartContainer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	f, _ := dialScenario(ctx, t, "SFTP_TEST_RESTART_ADDR")

	want, err := f.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatal(err)
	}
	file, err := f.OpenContext(ctx, "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	fi, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	// Stop well past the 1 MiB read-ahead buffer, with plenty still to read.
	const firstPart = 2 << 20
	if fi.Size() < firstPart+2<<20 {
		t.Fatalf("big.bin is %d bytes, the test needs at least %d", fi.Size(), firstPart+2<<20)
	}
	h := sha256.New()
	if n, err := io.CopyN(h, file, firstPart); err != nil || n != firstPart {
		t.Fatalf("first part: %d bytes, %v", n, err)
	}

	docker(ctx, t, "restart", "-t", "1", name)

	n, err := io.Copy(h, file)
	if err != nil {
		t.Fatalf("read after the restart: %v", err)
	}
	if n != fi.Size()-firstPart {
		t.Errorf("read %d bytes after the restart, want %d", n, fi.Size()-firstPart)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != strings.TrimSpace(string(want)) {
		t.Errorf("sha256 = %s, want %s", got, want)
	}

	// The file system as a whole survived: a new open, a stat and a listing work.
	if got, err := f.ReadFileContext(ctx, "hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Errorf("ReadFile after the restart = %q, %v", got, err)
	}
	if es, err := f.ReadDirContext(ctx, "dir"); err != nil || len(es) == 0 {
		t.Errorf("ReadDir after the restart = %d entries, %v", len(es), err)
	}
	again, err := f.OpenContext(ctx, "big.bin")
	if err != nil {
		t.Fatalf("Open after the restart: %v", err)
	}
	defer func() { _ = again.Close() }()
	buf := make([]byte, 4096)
	if _, err := again.(io.ReaderAt).ReadAt(buf, fi.Size()-int64(len(buf))); err != nil && !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt on the new handle: %v", err)
	}
}

// TestIntegrationRestartChangedFile replaces a file while sshd restarts. The
// open file notices the new connection, sees that the file is no longer the
// one it opened, and the read fails with sftp.ErrChanged (which matches
// fs.ErrChanged and io/fs.ErrInvalid), not with data from the new file. The
// file system stays usable. The read-ahead is off so that no buffered data
// of the old file hides the failure.
func TestIntegrationRestartChangedFile(t *testing.T) {
	name := restartContainer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	f, e := dialScenario(ctx, t, "SFTP_TEST_RESTART_ADDR", sftp.WithReadAhead(-1))

	const base = "changing.bin"
	path := strings.TrimSuffix(e.root, "/") + "/" + base
	// The container's shell makes the file, as root, readable by everyone.
	write := func(size int) {
		t.Helper()
		docker(ctx, t, "exec", name, "sh", "-c", `head -c "$1" /dev/urandom > "$2" && chmod 644 "$2"`, "sh", strconv.Itoa(size), path)
	}
	write(3 << 20)
	// t.Context is already canceled when cleanups run.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		docker(ctx, t, "exec", name, "rm", "-f", path)
	})

	file, err := f.OpenContext(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if n, err := io.CopyN(io.Discard, file, 1<<20); err != nil || n != 1<<20 {
		t.Fatalf("first part: %d bytes, %v", n, err)
	}

	docker(ctx, t, "restart", "-t", "1", name)
	write(2 << 20) // a different size, so the change cannot hide in one second

	_, err = io.Copy(io.Discard, file)
	if !errors.Is(err, sftp.ErrChanged) || !errors.Is(err, fs.ErrChanged) || !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("read of the replaced file: err = %v, want sftp.ErrChanged", err)
	}

	// The failure is that file's, not the file system's.
	if got, err := f.ReadFileContext(ctx, "hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Errorf("ReadFile after ErrChanged = %q, %v", got, err)
	}
	if fi, err := f.Stat(base); err != nil || fi.Size() != 2<<20 {
		t.Errorf("Stat of the new file = %v, %v", fi, err)
	}
}
