//go:build unix

package fs

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestRootM2FIFORejected checks that a named pipe inside a Root fails fast
// instead of blocking Open and ReadFile.
func TestRootM2FIFORejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	done := make(chan error, 2)
	go func() { _, err := root.Open("pipe"); done <- err }()
	go func() { _, err := root.ReadFile("pipe"); done <- err }()
	for range 2 {
		select {
		case err := <-done:
			var pe *PathError
			if !errors.Is(err, ErrInvalid) || !errors.As(err, &pe) {
				t.Errorf("err = %v; want *PathError wrapping ErrInvalid", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("blocked on FIFO")
		}
	}
}
