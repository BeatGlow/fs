package fs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"
)

// memFiles returns a Memory holding the given name to content pairs.
func memFiles(files map[string]string) *Memory {
	m := make(map[string][]byte, len(files))
	for k, v := range files {
		m[k] = []byte(v)
	}
	return NewMemory(m)
}

// mustAttach attaches f at path or fails the test.
func mustAttach(t testing.TB, tbl *MountTable, path string, f FS) {
	t.Helper()
	if err := tbl.Attach(path, f); err != nil {
		t.Fatalf("Attach(%q) = %v; want nil", path, err)
	}
}

// entryNames lists the names in a directory of fsys.
func entryNames(t testing.TB, fsys fs.FS, dir string) []string {
	t.Helper()
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		t.Fatalf("ReadDir(%q) = %v; want nil", dir, err)
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names
}

func TestNewMountTablePanicsOnNilBase(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("NewMountTable(nil) did not panic")
		}
	}()
	NewMountTable(nil)
}

func TestMountTableTypeIsBaseType(t *testing.T) {
	t.Parallel()
	tbl := NewMountTable(memFiles(nil))
	mustAttach(t, tbl, "m", mountMem(fstest.MapFS{}))
	if got := tbl.Type(); got != "memory" {
		t.Errorf("Type() = %q; want %q", got, "memory")
	}
}

func TestMountTableRouting(t *testing.T) {
	t.Parallel()
	type mount struct {
		path  string
		files map[string]string
	}
	tests := []struct {
		name    string
		base    map[string]string
		attach  []mount
		detach  []string
		want    map[string]string // name to content
		missing []string          // names that must be ErrNotExist
	}{
		{
			name:   "attached source serves its subtree and base keeps the rest",
			base:   map[string]string{"top": "t"},
			attach: []mount{{"m", map[string]string{"f": "f"}}},
			want:   map[string]string{"top": "t", "m/f": "f"},
		},
		{
			name: "longest match wins for nested mounts",
			attach: []mount{
				{"music", map[string]string{"a": "A", "live/x": "outer"}},
				{"music/live", map[string]string{"x": "inner"}},
			},
			want: map[string]string{"music/a": "A", "music/live/x": "inner"},
		},
		{
			name: "nested mounts route the same whatever the attach order",
			attach: []mount{
				{"music/live", map[string]string{"x": "inner"}},
				{"music", map[string]string{"a": "A", "live/x": "outer"}},
			},
			want: map[string]string{"music/a": "A", "music/live/x": "inner"},
		},
		{
			name: "detaching the inner mount exposes the outer one",
			attach: []mount{
				{"music", map[string]string{"a": "A", "live/x": "outer"}},
				{"music/live", map[string]string{"x": "inner"}},
			},
			detach: []string{"music/live"},
			want:   map[string]string{"music/a": "A", "music/live/x": "outer"},
		},
		{
			name: "detaching the outer mount keeps the inner one",
			attach: []mount{
				{"music", map[string]string{"a": "A"}},
				{"music/live", map[string]string{"x": "inner"}},
			},
			detach:  []string{"music"},
			want:    map[string]string{"music/live/x": "inner"},
			missing: []string{"music/a"},
		},
		{
			name:    "detached mount no longer serves its files",
			attach:  []mount{{"m", map[string]string{"f": "f"}}},
			detach:  []string{"m"},
			missing: []string{"m/f", "m"},
		},
		{
			name:   "detached mount shows the base file underneath",
			base:   map[string]string{"b/readme.txt": "base"},
			attach: []mount{{"b", map[string]string{"readme.txt": "mounted"}}},
			detach: []string{"b"},
			want:   map[string]string{"b/readme.txt": "base"},
		},
		{
			name:    "detached mount misses when the base has no such path",
			base:    map[string]string{"other": "o"},
			attach:  []mount{{"b", map[string]string{"readme.txt": "mounted"}}},
			detach:  []string{"b"},
			want:    map[string]string{"other": "o"},
			missing: []string{"b/readme.txt"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tbl := NewMountTable(memFiles(tc.base))
			for _, m := range tc.attach {
				mustAttach(t, tbl, m.path, memFiles(m.files))
			}
			for _, p := range tc.detach {
				if _, err := tbl.Detach(p); err != nil {
					t.Fatalf("Detach(%q) = %v; want nil", p, err)
				}
			}
			for name, content := range tc.want {
				got, err := fs.ReadFile(tbl, name)
				if err != nil {
					t.Errorf("ReadFile(%q) = %v; want %q", name, err, content)
					continue
				}
				if string(got) != content {
					t.Errorf("ReadFile(%q) = %q; want %q", name, got, content)
				}
			}
			for _, name := range tc.missing {
				if _, err := fs.Stat(tbl, name); !errors.Is(err, ErrNotExist) {
					t.Errorf("Stat(%q) error = %v; want ErrNotExist", name, err)
				}
				if _, err := tbl.Open(name); !errors.Is(err, ErrNotExist) {
					t.Errorf("Open(%q) error = %v; want ErrNotExist", name, err)
				}
			}
		})
	}
}

func TestMountTableDetachReturnsAttachedSource(t *testing.T) {
	t.Parallel()
	tbl := NewMountTable(memFiles(nil))
	src := memFiles(map[string]string{"f": "1"})
	mustAttach(t, tbl, "m", src)

	got, err := tbl.Detach("m")
	if err != nil {
		t.Fatalf("Detach(m) = %v; want nil", err)
	}
	if got != FS(src) {
		t.Errorf("Detach(m) returned %v; want the attached source", got)
	}
}

func TestMountTableAttachRefusals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
		want error // nil: the path attaches
	}{
		{"new path", "n", nil},
		{"nested new path", "a/b", nil},
		{"root", ".", ErrInvalid},
		{"already mounted", "m", ErrExist},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tbl := NewMountTable(memFiles(map[string]string{"keep": "k"}))
			first := memFiles(map[string]string{"f": "first"})
			mustAttach(t, tbl, "m", first)

			err := tbl.Attach(tc.path, memFiles(map[string]string{"f": "second"}))
			var pe *PathError
			switch {
			case tc.want == nil && err != nil:
				t.Fatalf("Attach(%q) = %v; want nil", tc.path, err)
			case tc.want != nil && (!errors.Is(err, tc.want) || !errors.As(err, &pe) || pe.Op != "attach" || pe.Path != tc.path):
				t.Fatalf("Attach(%q) error = %#v; want *PathError{Op: attach} wrapping %v", tc.path, err, tc.want)
			}
			// A refused Attach leaves the table, and the old mount, as it was.
			want := "first"
			if tc.want == nil {
				want = "second"
			}
			if tc.path == "." {
				if got := entryNames(t, tbl, "."); !slices.Equal(got, []string{"keep", "m"}) {
					t.Errorf("root after refused Attach = %v; want [keep m]", got)
				}
				return
			}
			if got, err := fs.ReadFile(tbl, tc.path+"/f"); err != nil || string(got) != want {
				t.Errorf("ReadFile(%s/f) = %q, %v; want %q", tc.path, got, err, want)
			}
		})
	}
}

func TestMountTableDetachTwiceReportsNotExist(t *testing.T) {
	t.Parallel()
	tbl := NewMountTable(memFiles(nil))
	mustAttach(t, tbl, "m", memFiles(nil))
	if _, err := tbl.Detach("m"); err != nil {
		t.Fatalf("first Detach(m) = %v; want nil", err)
	}
	for _, path := range []string{"m", "never/attached"} {
		got, err := tbl.Detach(path)
		var pe *PathError
		switch {
		case !errors.Is(err, ErrNotExist):
			t.Errorf("Detach(%q) error = %v; want ErrNotExist", path, err)
		case !errors.As(err, &pe) || pe.Op != "detach" || pe.Path != path:
			t.Errorf("Detach(%q) error = %#v; want *PathError{Op: detach, Path: %q}", path, err, path)
		case got != nil:
			t.Errorf("Detach(%q) returned %v with an error; want nil", path, got)
		}
	}
}

func TestMountTableDetachingAParentDoesNotDetachAChild(t *testing.T) {
	t.Parallel()
	tbl := NewMountTable(memFiles(nil))
	mustAttach(t, tbl, "a/b", memFiles(map[string]string{"f": "f"}))
	// "a" is only a synthesized directory, not a mount.
	if _, err := tbl.Detach("a"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Detach(a) error = %v; want ErrNotExist", err)
	}
	if got, err := fs.ReadFile(tbl, "a/b/f"); err != nil || string(got) != "f" {
		t.Errorf("ReadFile(a/b/f) = %q, %v; want %q, nil", got, err, "f")
	}
}

func TestMountTableInvalidPaths(t *testing.T) {
	t.Parallel()
	mem := memFiles(nil)
	tests := []struct {
		name string
		path string
		f    FS
	}{
		{"absolute path", "/abs", mem},
		{"dot dot element", "a/../b", mem},
		{"empty path", "", mem},
		{"trailing slash", "a/", mem},
		{"nil file system", "ok", nil},
	}
	for _, tc := range tests {
		t.Run("Attach "+tc.name, func(t *testing.T) {
			t.Parallel()
			tbl := NewMountTable(memFiles(map[string]string{"keep": "k"}))
			err := tbl.Attach(tc.path, tc.f)
			var pe *PathError
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Attach(%q) error = %v; want ErrInvalid", tc.path, err)
			}
			if !errors.As(err, &pe) || pe.Op != "attach" {
				t.Errorf("Attach(%q) error = %#v; want *PathError with Op attach", tc.path, err)
			}
			// A rejected Attach must leave the table as it was.
			if got := entryNames(t, tbl, "."); !slices.Equal(got, []string{"keep"}) {
				t.Errorf("root after rejected Attach = %v; want [keep]", got)
			}
		})
		if tc.f == nil {
			continue
		}
		t.Run("Detach "+tc.name, func(t *testing.T) {
			t.Parallel()
			tbl := NewMountTable(memFiles(nil))
			got, err := tbl.Detach(tc.path)
			var pe *PathError
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Detach(%q) error = %v; want ErrInvalid", tc.path, err)
			}
			if !errors.As(err, &pe) || pe.Op != "detach" {
				t.Errorf("Detach(%q) error = %#v; want *PathError with Op detach", tc.path, err)
			}
			if got != nil {
				t.Errorf("Detach(%q) returned %v with an error; want nil", tc.path, got)
			}
		})
	}
}

func TestMountTableSynthesizedParentsAndRootListing(t *testing.T) {
	t.Parallel()
	tbl := NewMountTable(memFiles(map[string]string{"top": "t", "m": "base file"}))
	mustAttach(t, tbl, "p/q/r", memFiles(map[string]string{"f": "f"}))
	mustAttach(t, tbl, "m", memFiles(map[string]string{"g": "g"}))
	mustAttach(t, tbl, "p/other", memFiles(nil))

	tests := []struct {
		dir  string
		want []string
	}{
		{".", []string{"m", "p", "top"}},
		{"p", []string{"other", "q"}},
		{"p/q", []string{"r"}},
		{"p/q/r", []string{"f"}},
		{"m", []string{"g"}},
	}
	for _, tc := range tests {
		t.Run(tc.dir, func(t *testing.T) {
			t.Parallel()
			if got := entryNames(t, tbl, tc.dir); !slices.Equal(got, tc.want) {
				t.Errorf("ReadDir(%q) = %v; want %v", tc.dir, got, tc.want)
			}
		})
	}

	info, err := fs.Stat(tbl, "p/q")
	if err != nil {
		t.Fatalf("Stat(p/q) = %v; want nil", err)
	}
	if want := fs.ModeDir | 0o555; info.Mode() != want || !info.ModTime().IsZero() {
		t.Errorf("Stat(p/q) mode %v, mtime %v; want synthesized %v and zero time", info.Mode(), info.ModTime(), want)
	}
	if info, err := fs.Stat(tbl, "m"); err != nil || !info.IsDir() {
		t.Errorf("Stat(m) = %v, %v; want a directory (mount shadows the base file)", info, err)
	}
}

func TestMountTableOnMountResultMergesRouting(t *testing.T) {
	t.Parallel()
	base := Mount(memFiles(map[string]string{"top": "t"}), "a", memFiles(map[string]string{"f": "af", "c/x": "shadowed"}))
	tbl := NewMountTable(base)
	mustAttach(t, tbl, "a/c", memFiles(map[string]string{"x": "inner"}))
	mustAttach(t, tbl, "b", memFiles(map[string]string{"y": "by"}))

	want := map[string]string{"top": "t", "a/f": "af", "a/c/x": "inner", "b/y": "by"}
	for name, content := range want {
		if got, err := fs.ReadFile(tbl, name); err != nil || string(got) != content {
			t.Errorf("ReadFile(%q) = %q, %v; want %q", name, got, err, content)
		}
	}
	// The mount inherited from base can be detached through the table.
	if _, err := tbl.Detach("a"); err != nil {
		t.Fatalf("Detach(a) = %v; want nil", err)
	}
	if _, err := fs.Stat(tbl, "a/f"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Stat(a/f) after Detach(a) error = %v; want ErrNotExist", err)
	}
	if got, err := fs.ReadFile(tbl, "a/c/x"); err != nil || string(got) != "inner" {
		t.Errorf("ReadFile(a/c/x) after Detach(a) = %q, %v; want %q", got, err, "inner")
	}
	// The Mount result itself never changes.
	if _, err := fs.Stat(base, "a/f"); err != nil {
		t.Errorf("Stat(a/f) on the original Mount = %v; want nil", err)
	}
}

func TestMountTableMatchesMountChain(t *testing.T) {
	t.Parallel()
	base := memFiles(map[string]string{"top": "t", "d/x": "x"})
	steps := []struct {
		path string
		src  *Memory
	}{
		{"m", memFiles(map[string]string{"f": "f", "sub/g": "g"})},
		{"p/q", memFiles(map[string]string{"h": "h"})},
		{"m/sub", memFiles(map[string]string{"z": "z"})},
		{"m", memFiles(map[string]string{"f": "f2", "k": "k", "sub/g": "g"})},
	}
	tbl := NewMountTable(base)
	var chain FS = base
	for _, s := range steps {
		// Mount replaces a path that is mounted; the table needs a Detach.
		_, _ = tbl.Detach(s.path)
		mustAttach(t, tbl, s.path, s.src)
		chain = Mount(chain, s.path, s.src)
	}

	expected := []string{"top", "d/x", "m/f", "m/k", "m/sub/z", "p/q/h"}
	if err := fstest.TestFS(tbl, expected...); err != nil {
		t.Errorf("TestFS(table): %v", err)
	}
	if err := fstest.TestFS(chain, expected...); err != nil {
		t.Errorf("TestFS(chain): %v", err)
	}

	for _, name := range []string{".", "d", "m", "m/sub", "p", "p/q", "top", "m/f", "m/sub/z", "m/sub/g", "nope", "p/nope"} {
		wantInfo, wantErr := fs.Stat(chain, name)
		gotInfo, gotErr := fs.Stat(tbl, name)
		if (wantErr == nil) != (gotErr == nil) {
			t.Errorf("Stat(%q) error = %v; chain gives %v", name, gotErr, wantErr)
			continue
		}
		if wantErr == nil && (gotInfo.Mode() != wantInfo.Mode() || gotInfo.Size() != wantInfo.Size() || gotInfo.IsDir() != wantInfo.IsDir()) {
			t.Errorf("Stat(%q) = %v size %d; chain gives %v size %d", name, gotInfo.Mode(), gotInfo.Size(), wantInfo.Mode(), wantInfo.Size())
		}
		wantNames, wantErr := fs.ReadDir(chain, name)
		gotNames, gotErr := fs.ReadDir(tbl, name)
		if (wantErr == nil) != (gotErr == nil) {
			t.Errorf("ReadDir(%q) error = %v; chain gives %v", name, gotErr, wantErr)
			continue
		}
		if len(gotNames) != len(wantNames) {
			t.Errorf("ReadDir(%q) has %d entries; chain has %d", name, len(gotNames), len(wantNames))
			continue
		}
		for i := range wantNames {
			if gotNames[i].Name() != wantNames[i].Name() || gotNames[i].Type() != wantNames[i].Type() {
				t.Errorf("ReadDir(%q)[%d] = %v; chain gives %v", name, i, gotNames[i], wantNames[i])
			}
		}
	}
}

func TestMountTableOpenFileKeepsReadingAfterDetach(t *testing.T) {
	t.Parallel()
	content := bytes.Repeat([]byte("0123456789abcdef"), 1024)
	tbl := NewMountTable(memFiles(nil))
	mustAttach(t, tbl, "m", NewMemory(map[string][]byte{"big": content}))

	f, err := tbl.OpenContext(t.Context(), "m/big")
	if err != nil {
		t.Fatalf("OpenContext(m/big) = %v; want nil", err)
	}
	half := make([]byte, len(content)/2)
	if _, err := io.ReadFull(f, half); err != nil {
		t.Fatalf("read before Detach = %v; want nil", err)
	}
	if _, err := tbl.Detach("m"); err != nil {
		t.Fatalf("Detach(m) = %v; want nil", err)
	}
	rest, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read after Detach = %v; want nil", err)
	}
	if got := slices.Concat(half, rest); !bytes.Equal(got, content) {
		t.Errorf("content after Detach differs: got %d bytes, want %d", len(got), len(content))
	}
	if err := f.Close(); err != nil {
		t.Errorf("Close after Detach = %v; want nil", err)
	}
	if _, err := tbl.Open("m/big"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Open(m/big) after Detach error = %v; want ErrNotExist", err)
	}
}

func TestMountTableOpenDirectoryKeepsListingAfterDetach(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		dir  string
		want []string
	}{
		{"table root with synthesized entries", ".", []string{"m", "n", "top"}},
		{"root directory of a mount", "m", []string{"a", "b", "c"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tbl := NewMountTable(memFiles(map[string]string{"top": "t"}))
			mustAttach(t, tbl, "m", memFiles(map[string]string{"a": "a", "b": "b", "c": "c"}))
			mustAttach(t, tbl, "n", memFiles(nil))

			d, err := tbl.Open(tc.dir)
			if err != nil {
				t.Fatalf("Open(%q) = %v; want nil", tc.dir, err)
			}
			defer func() { _ = d.Close() }()
			rd, ok := d.(fs.ReadDirFile)
			if !ok {
				t.Fatalf("Open(%q) returned %T; want a ReadDirFile", tc.dir, d)
			}
			first, err := rd.ReadDir(1)
			if err != nil || len(first) != 1 {
				t.Fatalf("ReadDir(1) = %v, %v; want one entry", first, err)
			}
			for _, p := range []string{"m", "n"} {
				if _, err := tbl.Detach(p); err != nil {
					t.Fatalf("Detach(%q) = %v; want nil", p, err)
				}
			}
			rest, err := rd.ReadDir(-1)
			if err != nil {
				t.Fatalf("ReadDir(-1) after Detach = %v; want nil", err)
			}
			got := []string{first[0].Name()}
			for _, e := range rest {
				got = append(got, e.Name())
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("listing across Detach = %v; want %v", got, tc.want)
			}
		})
	}
}

// closableFS wraps an FS whose files fail with ErrClosed once Close has been
// called, like a network source whose connection the owner has shut down.
type closableFS struct {
	FS
	closed atomic.Bool
}

func (c *closableFS) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *closableFS) Open(name string) (fs.File, error) { return openPlain(c, name) }

func (c *closableFS) OpenContext(ctx context.Context, name string) (File, error) {
	f, err := c.FS.OpenContext(ctx, name)
	if err != nil {
		return nil, err
	}
	return &closableFile{File: f, owner: c}, nil
}

type closableFile struct {
	File
	owner *closableFS
}

func (f *closableFile) check() error {
	if f.owner.closed.Load() {
		return &PathError{Op: "read", Path: "closable", Err: ErrClosed}
	}
	return nil
}

func (f *closableFile) Read(p []byte) (int, error) { return f.ReadContext(noCtx, p) }

func (f *closableFile) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	return f.File.ReadContext(ctx, p)
}

func TestMountTableClosedSourceErrorsReachTheOpenFile(t *testing.T) {
	t.Parallel()
	src := &closableFS{FS: memFiles(map[string]string{"f": "0123456789"})}
	tbl := NewMountTable(memFiles(nil))
	mustAttach(t, tbl, "m", src)

	f, err := tbl.OpenContext(t.Context(), "m/f")
	if err != nil {
		t.Fatalf("OpenContext(m/f) = %v; want nil", err)
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(f, buf); err != nil {
		t.Fatalf("read before Detach = %v; want nil", err)
	}
	got, err := tbl.Detach("m")
	if err != nil {
		t.Fatalf("Detach(m) = %v; want nil", err)
	}
	// The caller owns the source and closes it after Detach.
	if err := got.(*closableFS).Close(); err != nil {
		t.Fatalf("Close source = %v; want nil", err)
	}
	if _, err := f.ReadContext(t.Context(), buf); !errors.Is(err, ErrClosed) {
		t.Errorf("read after source Close error = %v; want ErrClosed", err)
	}
}

func TestMountTableDetachedFileFinishesBeforeCallerClosesSource(t *testing.T) {
	t.Parallel()
	src := &closableFS{FS: memFiles(map[string]string{"f": "0123456789"})}
	tbl := NewMountTable(memFiles(nil))
	mustAttach(t, tbl, "m", src)

	f, err := tbl.OpenContext(t.Context(), "m/f")
	if err != nil {
		t.Fatalf("OpenContext(m/f) = %v; want nil", err)
	}
	if _, err := tbl.Detach("m"); err != nil {
		t.Fatalf("Detach(m) = %v; want nil", err)
	}
	if src.closed.Load() {
		t.Fatal("Detach closed the source; the caller owns it")
	}
	got, err := io.ReadAll(f)
	if err != nil || string(got) != "0123456789" {
		t.Errorf("read after Detach = %q, %v; want the full content", got, err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("Close file = %v; want nil", err)
	}
}

func TestMountTableSubFollowsLaterAttachAndDetach(t *testing.T) {
	t.Parallel()
	tbl := NewMountTable(memFiles(map[string]string{"a/base": "b"}))
	sub, err := tbl.Sub("a")
	if err != nil {
		t.Fatalf("Sub(a) = %v; want nil", err)
	}
	if _, err := fs.ReadFile(sub, "x/f"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("ReadFile(x/f) before Attach error = %v; want ErrNotExist", err)
	}

	mustAttach(t, tbl, "a/x", memFiles(map[string]string{"f": "live"}))
	if got, err := fs.ReadFile(sub, "x/f"); err != nil || string(got) != "live" {
		t.Errorf("ReadFile(x/f) after Attach = %q, %v; want %q", got, err, "live")
	}
	if got := entryNames(t, sub, "."); !slices.Equal(got, []string{"base", "x"}) {
		t.Errorf("ReadDir(.) through the sub view = %v; want [base x]", got)
	}

	if _, err := tbl.Detach("a/x"); err != nil {
		t.Fatalf("Detach(a/x) = %v; want nil", err)
	}
	if _, err := fs.ReadFile(sub, "x/f"); !errors.Is(err, ErrNotExist) {
		t.Errorf("ReadFile(x/f) after Detach error = %v; want ErrNotExist", err)
	}
	if _, err := tbl.Sub("/bad"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Sub(/bad) error = %v; want ErrInvalid", err)
	}
}

func TestMountTableConcurrentAttachesAllLand(t *testing.T) {
	t.Parallel()
	const n = 64
	tbl := NewMountTable(memFiles(nil))
	start := make(chan struct{})
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			errs <- tbl.Attach(fmt.Sprintf("d%02d/m", i), memFiles(map[string]string{"f": fmt.Sprint(i)}))
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("Attach = %v; want nil", err)
		}
	}

	if got := entryNames(t, tbl, "."); len(got) != n {
		t.Errorf("root lists %d entries; want %d (an Attach was lost)", len(got), n)
	}
	for i := range n {
		name := fmt.Sprintf("d%02d/m/f", i)
		if got, err := fs.ReadFile(tbl, name); err != nil || string(got) != fmt.Sprint(i) {
			t.Errorf("ReadFile(%q) = %q, %v; want %q", name, got, err, fmt.Sprint(i))
		}
	}
}

func TestMountTableReadStaysCorrectWhileMountsChange(t *testing.T) {
	t.Parallel()
	const size = 4 << 20
	big := make([]byte, size)
	for i := range big {
		big[i] = byte(i*31 + i>>8)
	}
	tbl := NewMountTable(memFiles(map[string]string{"base.txt": "x"}))
	mustAttach(t, tbl, "a", NewMemory(map[string][]byte{"big.bin": big}))

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	f, err := tbl.OpenContext(ctx, "a/big.bin")
	if err != nil {
		t.Fatalf("OpenContext(a/big.bin) = %v; want nil", err)
	}
	defer func() { _ = f.Close() }()

	done := make(chan struct{})
	// tick carries a signal after each attach/detach round, so the reader can
	// make sure mounts keep changing while it reads.
	tick := make(chan struct{}, 1)
	errs := make(chan error, 4)
	fail := func(err error) {
		select {
		case errs <- err:
		default:
		}
	}
	var wg sync.WaitGroup
	for _, paths := range [][2]string{{"b", "a/extra"}, {"c", "a/other"}} {
		wg.Go(func() {
			src := memFiles(map[string]string{"f": "b"})
			for stop := false; !stop; {
				select {
				case <-done:
					stop = true // one last round after the reader finished
				default:
				}
				for _, p := range paths {
					if err := tbl.Attach(p, src); err != nil {
						fail(fmt.Errorf("Attach(%q): %w", p, err))
						return
					}
				}
				if names, err := fs.ReadDir(tbl, "."); err != nil || !slices.Contains(names2(names), "a") {
					fail(fmt.Errorf("ReadDir(.) = %v; want a listing with a: %w", names2(names), err))
					return
				}
				if info, err := fs.Stat(tbl, "."); err != nil || !info.IsDir() {
					fail(fmt.Errorf("Stat(.) = %v; want a directory: %w", info, err))
					return
				}
				if info, err := fs.Stat(tbl, "a/big.bin"); err != nil || info.Size() != size {
					fail(fmt.Errorf("Stat(a/big.bin) = %v; want size %d: %w", info, size, err))
					return
				}
				for _, p := range paths {
					if _, err := tbl.Detach(p); err != nil {
						fail(fmt.Errorf("Detach(%q): %w", p, err))
						return
					}
				}
				select {
				case tick <- struct{}{}:
				default:
				}
			}
		})
	}

	buf := make([]byte, 4096)
	off := 0
	var readErr error
	for chunk := 0; readErr == nil; chunk++ {
		if chunk%64 == 0 {
			select {
			case <-tick:
			case <-ctx.Done():
				readErr = fmt.Errorf("no attach/detach round finished: %w", ctx.Err())
				continue
			}
		}
		n, err := f.ReadContext(ctx, buf)
		if n > 0 && !bytes.Equal(buf[:n], big[off:off+n]) {
			readErr = fmt.Errorf("bytes at offset %d differ", off)
			break
		}
		off += n
		if errors.Is(err, io.EOF) {
			break
		}
		readErr = err
	}
	close(done)
	wg.Wait()
	close(errs)

	if readErr != nil {
		t.Errorf("read through the table: %v", readErr)
	} else if off != size {
		t.Errorf("read %d bytes; want %d", off, size)
	}
	for err := range errs {
		t.Error(err)
	}
}

// names2 returns the names of entries.
func names2(entries []DirEntry) []string {
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names
}

func TestMountTableLeavesNoGoroutinesBehind(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tbl := NewMountTable(memFiles(map[string]string{"base": "b"}))
		mustAttach(t, tbl, "a", memFiles(map[string]string{"f": "0123456789"}))

		var files []File
		for range 3 {
			f, err := tbl.OpenContext(context.Background(), "a/f")
			if err != nil {
				t.Fatalf("OpenContext(a/f) = %v; want nil", err)
			}
			files = append(files, f)
		}
		dir, err := tbl.OpenContext(context.Background(), ".")
		if err != nil {
			t.Fatalf("OpenContext(.) = %v; want nil", err)
		}

		errs := make(chan error, 16)
		var wg sync.WaitGroup
		for i := range 4 {
			wg.Go(func() {
				p := fmt.Sprintf("a/w%d", i)
				for range 20 {
					if err := tbl.Attach(p, memFiles(nil)); err != nil {
						errs <- err
						return
					}
					if _, err := fs.ReadDir(tbl, "a"); err != nil {
						errs <- err
						return
					}
					if _, err := tbl.Detach(p); err != nil {
						errs <- err
						return
					}
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("worker: %v", err)
		}

		for _, f := range files {
			if got, err := io.ReadAll(f); err != nil || string(got) != "0123456789" {
				t.Errorf("read = %q, %v; want the full content", got, err)
			}
			if err := f.Close(); err != nil {
				t.Errorf("Close file = %v; want nil", err)
			}
		}
		if err := dir.Close(); err != nil {
			t.Errorf("Close dir = %v; want nil", err)
		}
		// synctest.Test fails if any goroutine is still blocked on return.
	})
}
