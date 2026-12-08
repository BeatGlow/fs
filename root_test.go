package fs

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestRootFS(t *testing.T) {
	t.Parallel()
	dir := populate(t)
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	sub, err := root.Sub("sub")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		fsys   FS
		expect []string
	}{
		{"root", root, []string{"a.txt", "sub/b.txt", "sub/deep/c.md", "empty/.keep"}},
		{"dirfs", DirFS(dir), []string{"a.txt", "sub/b.txt", "sub/deep/c.md"}},
		{"sub", sub.(FS), []string{"b.txt", "deep/c.md"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.fsys.Type() != "file" {
				t.Errorf("Type = %q", tt.fsys.Type())
			}
			if err := fstest.TestFS(tt.fsys, tt.expect...); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRootConfinement(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	inside := filepath.Join(base, "inside")
	for _, d := range []string{outside, inside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(inside, "link")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if err := os.Symlink("../outside", filepath.Join(inside, "dirlink")); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(inside)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })

	for _, name := range []string{"../outside/secret", "/etc/passwd", filepath.Join(outside, "secret"), "link", "dirlink/secret", ".."} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if f, err := root.Open(name); err == nil {
				_ = f.Close()
				t.Errorf("Open(%q) succeeded", name)
			}
			if _, err := root.ReadFile(name); err == nil {
				t.Errorf("ReadFile(%q) succeeded", name)
			}
			if _, err := root.Sub(name); err == nil {
				t.Errorf("Sub(%q) succeeded", name)
			}
		})
	}
	if _, err := root.Open("nope"); !errors.Is(err, ErrNotExist) {
		t.Errorf("missing file err = %v", err)
	}
	// Lstat/Readlink on the link itself are allowed.
	fi, err := root.Lstat("link")
	if err != nil || fi.Mode()&ModeSymlink == 0 {
		t.Errorf("Lstat link = %v, %v", fi, err)
	}
	if got, err := root.Readlink("link"); err != nil || got == "" {
		t.Errorf("Readlink = %q, %v", got, err)
	}
	// Unconfined DirFS follows the symlink (documented difference).
	if _, err := DirFS(inside).Open("link"); err != nil {
		t.Errorf("DirFS follows symlink: %v", err)
	}
}

func TestRootMisc(t *testing.T) {
	t.Parallel()
	dir := populate(t)
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if root.Name() != dir {
		t.Errorf("Name = %q", root.Name())
	}
	r2, err := root.OpenRoot("sub")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := r2.ReadFile("b.txt"); err != nil || string(b) != "bravo" {
		t.Errorf("ReadFile = %q, %v", b, err)
	}
	_ = r2.Close()
	if _, err := OpenRoot(filepath.Join(dir, "missing")); err == nil {
		t.Error("OpenRoot missing succeeded")
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
}

// populate writes a small tree under a fresh temp dir.
func populate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"a.txt":         "alpha",
		"sub/b.txt":     "bravo",
		"sub/deep/c.md": "charlie",
		"empty/.keep":   "",
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestRootL6SubSharesDescriptor checks that Sub views keep working after
// siblings are closed and stay confined to their directory.
func TestRootL6SubSharesDescriptor(t *testing.T) {
	t.Parallel()
	root, err := OpenRoot(populate(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	for range 3 {
		s, err := root.Sub("sub")
		if err != nil {
			t.Fatal(err)
		}
		sr := s.(*Root)
		if err := sr.Close(); err != nil {
			t.Fatal(err)
		}
		if b, err := sr.ReadFile("b.txt"); err != nil || len(b) == 0 {
			t.Fatalf("ReadFile after view Close = %q, %v", b, err)
		}
		if _, err := sr.Open("../a.txt"); err == nil {
			t.Error("view escaped its directory")
		}
		_, err = sr.Open("missing")
		var pe *PathError
		if !errors.As(err, &pe) || pe.Path != "missing" {
			t.Errorf("error path = %v; want missing", err)
		}
	}
	if _, err := root.ReadFile("a.txt"); err != nil {
		t.Fatalf("parent unusable after view Close: %v", err)
	}
	if _, err := root.Sub("a.txt"); err == nil {
		t.Error("Sub of a file succeeded")
	}
}

func TestRootReadFileSizes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	for _, size := range []int{0, 1, 511, 512, 513, 4096, 70000} {
		want := bytes.Repeat([]byte{'x'}, size)
		name := fmt.Sprintf("f%d", size)
		if err := os.WriteFile(filepath.Join(dir, name), want, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := root.ReadFile(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("ReadFile(%q) = %d bytes, %v; want %d bytes", name, len(got), err, size)
		}
	}
	if _, err := root.ReadFile("."); err == nil {
		t.Error("ReadFile(.) on a directory succeeded")
	}
}
