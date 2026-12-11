package ftp

import (
	"errors"
	"testing"

	"github.com/BeatGlow/fs"
)

// TestReadFileTooLarge: a file over MaxReadFile fails with the shared
// fs.ErrFileTooLarge, which still matches fs.ErrInvalid.
func TestReadFileTooLarge(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/", WithLimits(0, 0, 0, 1<<10))
	_, err := f.ReadFile("big.bin")
	if !errors.Is(err, fs.ErrFileTooLarge) {
		t.Fatalf("ReadFile over MaxReadFile error = %v, want fs.ErrFileTooLarge", err)
	}
}
