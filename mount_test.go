package fs

import (
	"context"
	"errors"
	"io"
	iofs "io/fs"
	"testing"
	"testing/fstest"
)

func mountMem(m fstest.MapFS) FS { return Wrap("memory", m) }

func mfile(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

func TestMountTestFS(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		fsys     FS
		expected []string
	}{
		{
			name: "simple",
			fsys: Mount(mountMem(fstest.MapFS{"top": mfile("t"), "d/x": mfile("x")}), "m",
				mountMem(fstest.MapFS{"f": mfile("f"), "sub/g": mfile("g")})),
			expected: []string{"top", "d/x", "m/f", "m/sub/g"},
		},
		{
			name: "missing parents",
			fsys: Mount(mountMem(fstest.MapFS{"top": mfile("t")}), "p/q/r",
				mountMem(fstest.MapFS{"file": mfile("f"), "d/e": mfile("e")})),
			expected: []string{"top", "p/q/r/file", "p/q/r/d/e"},
		},
		{
			name: "shadow dir",
			fsys: Mount(mountMem(fstest.MapFS{"a/x": mfile("x"), "a/y": mfile("y"), "b": mfile("b")}), "a",
				mountMem(fstest.MapFS{"z": mfile("z")})),
			expected: []string{"a/z", "b"},
		},
		{
			name: "shadow file",
			fsys: Mount(mountMem(fstest.MapFS{"f": mfile("f"), "a": mfile("a")}), "f",
				mountMem(fstest.MapFS{"g": mfile("g")})),
			expected: []string{"f/g", "a"},
		},
		{
			name: "file where synthetic parent goes",
			fsys: Mount(mountMem(fstest.MapFS{"a": mfile("a")}), "a/b",
				mountMem(fstest.MapFS{"f": mfile("f")})),
			expected: []string{"a/b/f"},
		},
		{
			name: "nested",
			fsys: Mount(Mount(mountMem(fstest.MapFS{"a/base": mfile("b")}), "a",
				mountMem(fstest.MapFS{"x": mfile("x"), "b/shadowed": mfile("s")})), "a/b",
				mountMem(fstest.MapFS{"c": mfile("c")})),
			expected: []string{"a/x", "a/b/c"},
		},
		{
			name: "root",
			fsys: Mount(mountMem(fstest.MapFS{"old": mfile("o")}), ".",
				mountMem(fstest.MapFS{"n": mfile("n"), "d/m": mfile("m")})),
			expected: []string{"n", "d/m"},
		},
		{
			name: "root with deeper mount",
			fsys: Mount(Mount(mountMem(nil), ".", mountMem(fstest.MapFS{"n": mfile("n"), "d/m": mfile("m")})),
				"d/e", mountMem(fstest.MapFS{"z": mfile("z")})),
			expected: []string{"n", "d/m", "d/e/z"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := fstest.TestFS(tc.fsys, tc.expected...); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMountType(t *testing.T) {
	t.Parallel()
	base := Wrap("custom", fstest.MapFS{})
	m := Mount(base, "a", Wrap("other", fstest.MapFS{}))
	if got := m.Type(); got != "custom" {
		t.Errorf("Type() = %q, want custom", got)
	}
	if got := Mount(m, "b", mountMem(nil)).Type(); got != "custom" {
		t.Errorf("chained Type() = %q, want custom", got)
	}
	if got := Mount(base, ".", mountMem(nil)).Type(); got != "custom" {
		t.Errorf("root Type() = %q, want custom", got)
	}
}

func TestMountRouting(t *testing.T) {
	t.Parallel()
	base := mountMem(fstest.MapFS{"a/bc/f": mfile("base"), "a/f": mfile("base-a")})
	m := Mount(Mount(Mount(base, "a", mountMem(fstest.MapFS{"f": mfile("X")})), "a/b",
		mountMem(fstest.MapFS{"f": mfile("Y")})), "a/b", mountMem(fstest.MapFS{"f": mfile("Z")}))
	tests := []struct{ name, want string }{
		{"a/f", "X"},
		{"a/b/f", "Z"}, // later mount wins
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, err := iofs.ReadFile(m, tc.name)
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != tc.want {
				t.Errorf("got %q, want %q", b, tc.want)
			}
		})
	}
	// "a/bc" must not be captured by the "a/b" mount; "a" is shadowed so the
	// base file is gone.
	if _, err := iofs.ReadFile(m, "a/bc/f"); !errors.Is(err, ErrNotExist) {
		t.Errorf("a/bc/f: err = %v, want ErrNotExist", err)
	}
	m2 := Mount(base, "a/b", mountMem(fstest.MapFS{"f": mfile("Y")}))
	b, err := iofs.ReadFile(m2, "a/bc/f")
	if err != nil || string(b) != "base" {
		t.Errorf("a/bc/f = %q, %v; want base", b, err)
	}
	b, err = iofs.ReadFile(m2, "a/f")
	if err != nil || string(b) != "base-a" {
		t.Errorf("a/f = %q, %v; want base-a", b, err)
	}
}

func TestMountInvalidPathPanics(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"", "/a", "a/", "a//b", "../a", "a/./b", "a/.."} {
		t.Run(p, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("Mount(%q) did not panic", p)
				}
			}()
			Mount(mountMem(nil), p, mountMem(nil))
		})
	}
}

func TestMountInvalidOpen(t *testing.T) {
	t.Parallel()
	m := Mount(mountMem(fstest.MapFS{"x": mfile("x")}), "a", mountMem(nil))
	for _, name := range []string{"", "/a", "a/", "../a", "a//b", "a/../x"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := m.Open(name); !errors.Is(err, ErrInvalid) {
				t.Errorf("Open: err = %v, want ErrInvalid", err)
			}
			if _, err := iofs.Stat(m, name); !errors.Is(err, ErrInvalid) {
				t.Errorf("Stat: err = %v, want ErrInvalid", err)
			}
			if _, err := iofs.ReadFile(m, name); !errors.Is(err, ErrInvalid) {
				t.Errorf("ReadFile: err = %v, want ErrInvalid", err)
			}
			if _, err := iofs.ReadDir(m, name); !errors.Is(err, ErrInvalid) {
				t.Errorf("ReadDir: err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestMountErrorPaths(t *testing.T) {
	t.Parallel()
	m := Mount(mountMem(fstest.MapFS{"x": mfile("x")}), "a/b", mountMem(fstest.MapFS{"f": mfile("f")}))
	for _, name := range []string{"a/b/missing", "a/b/f/g", "a/missing", "missing", "a/b/missing/deep"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			check := func(op string, err error) {
				t.Helper()
				var pe *PathError
				if !errors.As(err, &pe) {
					t.Fatalf("%s: err = %v, want *PathError", op, err)
				}
				if pe.Path != name {
					t.Errorf("%s: Path = %q, want %q", op, pe.Path, name)
				}
				if !errors.Is(err, ErrNotExist) {
					t.Errorf("%s: err = %v, want ErrNotExist", op, err)
				}
			}
			_, err := m.Open(name)
			check("Open", err)
			_, err = iofs.Stat(m, name)
			check("Stat", err)
			_, err = iofs.ReadFile(m, name)
			check("ReadFile", err)
			_, err = iofs.ReadDir(m, name)
			check("ReadDir", err)
		})
	}
}

func TestMountSynthetic(t *testing.T) {
	t.Parallel()
	m := Mount(mountMem(fstest.MapFS{"top": mfile("t")}), "p/q", mountMem(fstest.MapFS{"f": mfile("f")}))
	info, err := iofs.Stat(m, "p")
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode() != ModeDir|0o555 || !info.ModTime().IsZero() || info.Name() != "p" {
		t.Errorf("unexpected synthetic info: %v %v %v", info.Name(), info.Mode(), info.ModTime())
	}
	ents, err := iofs.ReadDir(m, ".")
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 2 || ents[0].Name() != "p" || ents[1].Name() != "top" {
		t.Errorf("root entries = %v", ents)
	}
	q, err := iofs.Stat(m, "p/q")
	if err != nil || q.Name() != "q" || !q.IsDir() {
		t.Errorf("mount root stat = %v, %v", q, err)
	}
}

func TestMountDirSemantics(t *testing.T) {
	t.Parallel()
	m := Mount(mountMem(fstest.MapFS{"a": mfile("a"), "b": mfile("b")}), "m", mountMem(nil))
	f, err := m.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	d, ok := f.(ReadDirFile)
	if !ok {
		t.Fatal("not a ReadDirFile")
	}
	ents, err := d.ReadDir(2)
	if err != nil || len(ents) != 2 {
		t.Fatalf("ReadDir(2) = %v, %v", ents, err)
	}
	ents, err = d.ReadDir(2)
	if err != nil || len(ents) != 1 {
		t.Fatalf("ReadDir(2) = %v, %v", ents, err)
	}
	if _, err = d.ReadDir(1); !errors.Is(err, io.EOF) {
		t.Errorf("at end: err = %v, want io.EOF", err)
	}
	if ents, err = d.ReadDir(-1); err != nil || len(ents) != 0 {
		t.Errorf("ReadDir(-1) at end = %v, %v", ents, err)
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReadDir(-1); !errors.Is(err, ErrClosed) {
		t.Errorf("after close: err = %v, want ErrClosed", err)
	}
	if _, err = d.Stat(); !errors.Is(err, ErrClosed) {
		t.Errorf("Stat after close: err = %v, want ErrClosed", err)
	}
}

func TestMountSub(t *testing.T) {
	t.Parallel()
	m := Mount(mountMem(fstest.MapFS{"a/x": mfile("x")}), "a/m",
		mountMem(fstest.MapFS{"f": mfile("f"), "d/g": mfile("g")}))
	tests := []struct {
		dir, name, want string
	}{
		{"a", "m/f", "f"},
		{"a", "x", "x"},
		{"a/m", "d/g", "g"},
		{"a/m/d", "g", "g"},
		{"a/m", "f", "f"},
	}
	for _, tc := range tests {
		t.Run(tc.dir+"|"+tc.name, func(t *testing.T) {
			t.Parallel()
			sub, err := iofs.Sub(m, tc.dir)
			if err != nil {
				t.Fatal(err)
			}
			if f, ok := sub.(FS); !ok || f.Type() != "memory" {
				t.Errorf("Sub result %T not an FS of type memory", sub)
			}
			b, err := iofs.ReadFile(sub, tc.name)
			if err != nil || string(b) != tc.want {
				t.Errorf("ReadFile = %q, %v; want %q", b, err, tc.want)
			}
		})
	}
	sub, err := iofs.Sub(m, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "x", "m/f", "m/d/g"); err != nil {
		t.Error(err)
	}
	if _, err := iofs.Sub(m, "/bad"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Sub invalid: err = %v", err)
	}
}

func FuzzMountPath(f *testing.F) {
	for _, s := range []string{".", "a", "a/b", "x/y/z", "base.txt", "dir"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if !iofs.ValidPath(p) {
			return
		}
		base := mountMem(fstest.MapFS{"base.txt": mfile("base"), "dir/inner": mfile("i")})
		other := mountMem(fstest.MapFS{"file": mfile("hello"), "sub/deep": mfile("deep")})
		m := Mount(base, p, other)
		join := func(n string) string {
			if p == "." {
				return n
			}
			return p + "/" + n
		}
		if b, err := iofs.ReadFile(m, join("file")); err != nil || string(b) != "hello" {
			t.Fatalf("ReadFile(%q) = %q, %v", join("file"), b, err)
		}
		if _, err := iofs.Stat(m, join("sub/deep")); err != nil {
			t.Fatalf("Stat deep: %v", err)
		}
		for _, n := range []string{p, ".", "base.txt", "dir", "nope"} {
			if f, err := m.Open(n); err == nil {
				_ = f.Close()
			}
			_, _ = iofs.Stat(m, n)
			_, _ = iofs.ReadDir(m, n)
		}
		info, err := iofs.Stat(m, p)
		if err != nil || !info.IsDir() {
			t.Fatalf("Stat(%q) = %v, %v", p, info, err)
		}
	})
}

func TestMountStatTyped(t *testing.T) {
	t.Parallel()
	base := Wrap("a", fstest.MapFS{"base.txt": mfile("b"), "d/x": mfile("x")})
	inner := Mount(Wrap("b", fstest.MapFS{"f": mfile("f")}), "n", Wrap("c", fstest.MapFS{"g": mfile("g")}))
	m := Mount(base, "p/q", inner)
	tests := []struct {
		name, kind, base string
	}{
		{"base.txt", "a", "base.txt"},
		{"d", "a", "d"},
		{".", "a", "."},
		{"p", "a", "p"},     // synthesized
		{"p/q", "b", "q"},   // mount root, named after last element
		{"p/q/f", "b", "f"}, // mounted FS's own base
		{"p/q/n", "c", "n"}, // nested composite reports the leaf
		{"p/q/n/g", "c", "g"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ti, err := StatTyped(m, tc.name)
			if err != nil {
				t.Fatal(err)
			}
			if ti.FSType() != tc.kind {
				t.Errorf("FSType = %q, want %q", ti.FSType(), tc.kind)
			}
			if ti.Name() != tc.base {
				t.Errorf("Name = %q, want %q", ti.Name(), tc.base)
			}
		})
	}
	if _, err := StatTyped(m, "p/q/none"); !errors.Is(err, ErrNotExist) {
		t.Errorf("missing: err = %v", err)
	}
	if _, err := StatTyped(m, "/bad"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid: err = %v", err)
	}
}

// outerErr wraps a *PathError the way a protocol error type might.
type outerErr struct{ err error }

func (e *outerErr) Error() string { return "outer: " + e.err.Error() }
func (e *outerErr) Unwrap() error { return e.err }

// outerFS fails every Open and Stat with an *outerErr. It has no Sub method.
type outerFS struct{ FS }

func (o outerFS) OpenContext(_ context.Context, name string) (File, error) {
	return nil, &outerErr{&PathError{Op: "open", Path: "inner/" + name, Err: ErrPermission}}
}

func (o outerFS) StatContext(_ context.Context, name string) (FileInfo, error) {
	return nil, &outerErr{&PathError{Op: "stat", Path: "inner/" + name, Err: ErrPermission}}
}

// TestMountL7OuterErrorSurvives checks that Mount and Sub do not strip an
// outer error type that wraps a *PathError.
func TestMountL7OuterErrorSurvives(t *testing.T) {
	t.Parallel()
	bad := outerFS{FS: mountMem(nil)}
	m := Mount(bad, "m", mountMem(nil))
	_, err := m.OpenContext(context.Background(), "x")
	var oe *outerErr
	if !errors.As(err, &oe) {
		t.Errorf("Mount: outer error lost: %T %v", err, err)
	}
	sub, err := Sub(bad, "d")
	if err != nil {
		t.Fatal(err)
	}
	_, err = sub.StatContext(context.Background(), "x")
	if !errors.As(err, &oe) || !errors.Is(err, ErrPermission) {
		t.Errorf("Sub: outer error lost: %T %v", err, err)
	}
}

// fixedIDInfo is a FileInfo with identity.
type fixedIDInfo struct{ FileInfo }

func (fixedIDInfo) FileID() string  { return "id1" }
func (fixedIDInfo) Version() string { return "v1" }

// TestRenameInfoL4KeepsIdentity checks that renaming a FileInfo keeps FileID
// and Version.
func TestRenameInfoL4KeepsIdentity(t *testing.T) {
	t.Parallel()
	info, err := mountMem(fstest.MapFS{"f": mfile("x")}).StatContext(context.Background(), "f")
	if err != nil {
		t.Fatal(err)
	}
	r := renameInfo(fixedIDInfo{info}, "new")
	if r.Name() != "new" {
		t.Errorf("Name = %q", r.Name())
	}
	id, ok := r.(IdentityInfo)
	if !ok || id.FileID() != "id1" || id.Version() != "v1" {
		t.Errorf("identity lost: %T", r)
	}
	ti := WithFSType(r, "k")
	if id, ok := ti.(IdentityInfo); !ok || id.FileID() != "id1" {
		t.Errorf("identity lost after WithFSType: %T", ti)
	}
	if _, ok := renameInfo(info, "n").(IdentityInfo); ok {
		t.Error("plain info gained identity")
	}
}

// TestMountL5SubSynthesizedDir checks that Sub of a directory that exists only
// because a mount point lies below it works like Open and ReadDir.
func TestMountL5SubSynthesizedDir(t *testing.T) {
	t.Parallel()
	// A Root base fails Sub for a directory that does not exist.
	base, err := OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	m := Mount(base, "a/b", mountMem(fstest.MapFS{"f": mfile("F")}))
	sub, err := Sub(m, "a")
	if err != nil {
		t.Fatalf("Sub(a): %v", err)
	}
	b, err := ReadFile(sub, "b/f")
	if err != nil || string(b) != "F" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
}
