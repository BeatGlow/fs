package fs

import (
	"context"
	"errors"
	"io"
	iofs "io/fs"
	"slices"
	"testing"
	"testing/fstest"
)

func memLayer(m fstest.MapFS) FS { return Wrap("memory", m) }

func file(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

// errFS fails every open of "bad" with errBoom and reports everything else
// as not existing.
type errFS struct{}

var errBoom = errors.New("boom")

func (errFS) Type() string { return "err" }
func (errFS) Open(name string) (iofs.File, error) {
	if name == "bad" {
		return nil, &PathError{Op: "open", Path: name, Err: errBoom}
	}
	return nil, &PathError{Op: "open", Path: name, Err: ErrNotExist}
}

func names(es []DirEntry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Name()
	}
	return out
}

func TestUnionType(t *testing.T) {
	t.Parallel()
	if got := Union().Type(); got != "union" {
		t.Fatalf("Type() = %q", got)
	}
}

func TestUnionFSTest(t *testing.T) {
	t.Parallel()
	a := fstest.MapFS{"a.txt": file("a"), "d/x": file("x"), "d/sub/y": file("y")}
	b := fstest.MapFS{"b.txt": file("b"), "d/z": file("z"), "d/sub/w": file("w"), "a.txt": file("shadowed")}
	c := fstest.MapFS{"c.txt": file("c"), "e/f": file("f"), "d": file("file-not-dir")}

	tests := []struct {
		name   string
		layers []FS
		expect []string
	}{
		{"zero", nil, nil},
		{"one", []FS{memLayer(a)}, []string{"a.txt", "d/x", "d/sub/y"}},
		{"two", []FS{memLayer(a), memLayer(b)}, []string{"a.txt", "b.txt", "d/x", "d/z", "d/sub/y", "d/sub/w"}},
		{"three", []FS{memLayer(a), memLayer(b), memLayer(c)},
			[]string{"a.txt", "b.txt", "c.txt", "d/x", "d/z", "d/sub/y", "d/sub/w", "e/f"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := fstest.TestFS(Union(tt.layers...), tt.expect...); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUnionShadowing(t *testing.T) {
	t.Parallel()
	u := Union(
		memLayer(fstest.MapFS{"f": file("one")}),
		memLayer(fstest.MapFS{"f": file("two"), "g": file("g")}),
	)
	tests := []struct {
		path string
		want string
	}{{"f", "one"}, {"g", "g"}}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			got, err := iofs.ReadFile(u, tt.path)
			if err != nil || string(got) != tt.want {
				t.Fatalf("ReadFile = %q, %v; want %q", got, err, tt.want)
			}
			f, err := u.Open(tt.path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			b, _ := io.ReadAll(f)
			if string(b) != tt.want {
				t.Fatalf("Open read = %q; want %q", b, tt.want)
			}
		})
	}
}

func TestUnionMergedReadDir(t *testing.T) {
	t.Parallel()
	u := Union(
		memLayer(fstest.MapFS{"d/b": file("1"), "d/d": file("1")}),
		memLayer(fstest.MapFS{"d/a": file("2"), "d/b/inner": file("2"), "d/c": file("2")}),
	)
	es, err := iofs.ReadDir(u, "d")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(es), []string{"a", "b", "c", "d"}; !slices.Equal(got, want) {
		t.Fatalf("names = %v; want %v", got, want)
	}
	// "b" is a file in the first layer and shadows the later directory.
	if es[1].IsDir() {
		t.Fatal("entry b should be the first layer's file")
	}
	root, err := iofs.ReadDir(u, ".")
	if err != nil || !slices.Equal(names(root), []string{"d"}) {
		t.Fatalf("root = %v, %v", names(root), err)
	}
}

func TestUnionFileDirConflict(t *testing.T) {
	t.Parallel()
	fileFirst := Union(
		memLayer(fstest.MapFS{"p": file("file")}),
		memLayer(fstest.MapFS{"p/x": file("x")}),
	)
	dirFirst := Union(
		memLayer(fstest.MapFS{"p/x": file("x")}),
		memLayer(fstest.MapFS{"p": file("file")}),
		memLayer(fstest.MapFS{"p/y": file("y")}),
	)
	t.Run("file wins", func(t *testing.T) {
		t.Parallel()
		info, err := iofs.Stat(fileFirst, "p")
		if err != nil || info.IsDir() {
			t.Fatalf("Stat = %v, %v; want file", info, err)
		}
		if _, err := iofs.ReadDir(fileFirst, "p"); err == nil {
			t.Fatal("ReadDir on file should fail")
		}
		// A file hides everything below it in later layers.
		if _, err := iofs.Stat(fileFirst, "p/x"); !errors.Is(err, ErrNotExist) {
			t.Fatalf("p/x err = %v", err)
		}
	})
	t.Run("dir wins", func(t *testing.T) {
		t.Parallel()
		es, err := iofs.ReadDir(dirFirst, "p")
		if err != nil || !slices.Equal(names(es), []string{"x"}) { // the file in layer 2 hides layer 3
			t.Fatalf("ReadDir = %v, %v", names(es), err)
		}
	})
}

func TestUnionLayerError(t *testing.T) {
	t.Parallel()
	u := Union(Wrap("err", errFS{}), memLayer(fstest.MapFS{"bad": file("x"), "ok": file("ok")}))
	tests := []struct {
		name string
		call func() error
	}{
		{"open", func() error { _, err := u.Open("bad"); return err }},
		{"stat", func() error { _, err := iofs.Stat(u, "bad"); return err }},
		{"readfile", func() error { _, err := iofs.ReadFile(u, "bad"); return err }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := tt.call(); !errors.Is(err, errBoom) {
				t.Fatalf("err = %v; want errBoom", err)
			}
		})
	}
	if b, err := iofs.ReadFile(u, "ok"); err != nil || string(b) != "ok" {
		t.Fatalf("ok = %q, %v", b, err)
	}
	if _, err := u.Open("missing"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("missing err = %v", err)
	}
}

func TestUnionReadDirPagination(t *testing.T) {
	t.Parallel()
	u := Union(
		memLayer(fstest.MapFS{"d/a": file(""), "d/c": file("")}),
		memLayer(fstest.MapFS{"d/b": file(""), "d/d": file(""), "d/e": file("")}),
	)
	f, err := u.Open("d")
	if err != nil {
		t.Fatal(err)
	}
	dir, ok := f.(ReadDirFile)
	if !ok {
		t.Fatal("not a ReadDirFile")
	}
	var got []string
	for _, n := range []int{2, 2, 2} {
		es, err := dir.ReadDir(n)
		if len(got) < 4 && err != nil {
			t.Fatal(err)
		}
		got = append(got, names(es)...)
		if len(got) == 5 && err == nil {
			// last call must report EOF with nothing
			es, err = dir.ReadDir(1)
			if len(es) != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("after end: %v, %v", es, err)
			}
			break
		}
	}
	if !slices.Equal(got, []string{"a", "b", "c", "d", "e"}) {
		t.Fatalf("got %v", got)
	}
	// n <= 0 returns the remainder with a nil error, even when empty.
	es, err := dir.ReadDir(-1)
	if err != nil || len(es) != 0 {
		t.Fatalf("ReadDir(-1) = %v, %v", es, err)
	}
	if _, err := dir.Read(make([]byte, 1)); err == nil {
		t.Fatal("Read on dir should fail")
	}
	if err := dir.(File).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.ReadDir(1); !errors.Is(err, ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
	if _, err := f.Stat(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Stat after close: %v", err)
	}
	if err := f.Close(); !errors.Is(err, ErrClosed) {
		t.Fatalf("double close: %v", err)
	}
}

func TestUnionInvalidPaths(t *testing.T) {
	t.Parallel()
	u := Union(memLayer(fstest.MapFS{"a": file("a")}))
	for _, p := range []string{"", "/a", "a/", "../a", "a/../b", "./a"} {
		t.Run(p, func(t *testing.T) {
			t.Parallel()
			calls := map[string]func() error{
				"open":     func() error { _, err := u.Open(p); return err },
				"stat":     func() error { _, err := iofs.Stat(u, p); return err },
				"readfile": func() error { _, err := iofs.ReadFile(u, p); return err },
				"readdir":  func() error { _, err := iofs.ReadDir(u, p); return err },
			}
			for name, call := range calls {
				if err := call(); !errors.Is(err, ErrInvalid) {
					t.Errorf("%s(%q) err = %v; want ErrInvalid", name, p, err)
				}
			}
		})
	}
}

func TestUnionEmpty(t *testing.T) {
	t.Parallel()
	u := Union()
	es, err := iofs.ReadDir(u, ".")
	if err != nil || len(es) != 0 {
		t.Fatalf("ReadDir = %v, %v", es, err)
	}
	info, err := iofs.Stat(u, ".")
	if err != nil || !info.IsDir() {
		t.Fatalf("Stat = %v, %v", info, err)
	}
	if _, err := u.Open("x"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
}

func TestUnionSub(t *testing.T) {
	t.Parallel()
	u := Union(
		memLayer(fstest.MapFS{"d/a": file("a1"), "d/s/x": file("x")}),
		memLayer(fstest.MapFS{"d/a": file("a2"), "d/b": file("b"), "f": file("f")}),
	)

	sub, err := Sub(u, "d")
	if err != nil {
		t.Fatal(err)
	}
	if sub.Type() != "union" {
		t.Fatalf("Type = %q", sub.Type())
	}
	if err := fstest.TestFS(sub, "a", "b", "s/x"); err != nil {
		t.Fatal(err)
	}
	if b, _ := iofs.ReadFile(sub, "a"); string(b) != "a1" {
		t.Fatalf("a = %q", b)
	}
	tests := []struct {
		dir     string
		wantErr error
	}{
		{"missing", ErrNotExist},
		{"f", ErrNotExist},
		{"../d", ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			t.Parallel()
			if _, err := Sub(u, tt.dir); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v; want %v", err, tt.wantErr)
			}
		})
	}
}

func TestUnionStatTyped(t *testing.T) {
	t.Parallel()
	inner := Union(
		Wrap("b", fstest.MapFS{"b.txt": file("b"), "shared": file("b")}),
		Wrap("c", fstest.MapFS{"c.txt": file("c"), "d/x": file("x")}),
	)
	u := Union(
		Wrap("a", fstest.MapFS{"a.txt": file("a"), "shared": file("a"), "d/y": file("y")}),
		inner,
	)
	tests := []struct {
		path string
		want string
		err  error
	}{
		{"a.txt", "a", nil},
		{"shared", "a", nil},
		{"b.txt", "b", nil},
		{"c.txt", "c", nil},
		{"d", "a", nil},
		{"d/x", "c", nil},
		{"nope", "", ErrNotExist},
		{"/bad", "", ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			fi, err := StatTyped(u, tt.path)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("err = %v; want %v", err, tt.err)
				}
				return
			}
			if err != nil || fi.FSType() != tt.want {
				t.Fatalf("FSType = %v, %v; want %q", fi, err, tt.want)
			}
		})
	}
	if fi, err := StatTyped(Union(), "."); err != nil || fi.FSType() != "union" || !fi.IsDir() {
		t.Fatalf("empty root = %v, %v", fi, err)
	}
}

func TestUnionFileShadowsBelow(t *testing.T) {
	t.Parallel()
	u := Union(
		memLayer(fstest.MapFS{"a": file("x"), "q/r": file("r")}),
		memLayer(fstest.MapFS{"a/b/c": file("c"), "q/s": file("s"), "z": file("z")}),
		memLayer(fstest.MapFS{"z/y": file("y")}),
	)
	for _, p := range []string{"a/b", "a/b/c", "z/y"} {
		t.Run(p, func(t *testing.T) {
			t.Parallel()
			calls := map[string]func() error{
				"open":     func() error { _, err := u.Open(p); return err },
				"stat":     func() error { _, err := iofs.Stat(u, p); return err },
				"statt":    func() error { _, err := StatTyped(u, p); return err },
				"readfile": func() error { _, err := iofs.ReadFile(u, p); return err },
				"readdir":  func() error { _, err := iofs.ReadDir(u, p); return err },
			}
			for name, call := range calls {
				if err := call(); !errors.Is(err, ErrNotExist) {
					t.Errorf("%s(%q) err = %v; want ErrNotExist", name, p, err)
				}
			}
		})
	}
	// "a" is a file in layer one, so Sub must not fall through to layer two.
	if _, err := Sub(u, "a"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("Sub(a) err = %v", err)
	}
	if _, err := Sub(u, "a/b"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("Sub(a/b) err = %v", err)
	}
	// Unrelated merging still works.
	es, err := iofs.ReadDir(u, "q")
	if err != nil || !slices.Equal(names(es), []string{"r", "s"}) {
		t.Fatalf("q = %v, %v", names(es), err)
	}
	if _, ok := u.(iofs.SubFS); !ok {
		t.Fatal("union does not implement SubFS")
	}
}

// TestUnionM3FileShadowsLaterDirs checks that a file in a middle layer hides
// the directory of the same name in later layers for ReadDir and Sub.
func TestUnionM3FileShadowsLaterDirs(t *testing.T) {
	t.Parallel()
	u := Union(
		memLayer(fstest.MapFS{"d/a": file("a")}),
		memLayer(fstest.MapFS{"d": file("file")}),
		memLayer(fstest.MapFS{"d/x": file("x")}),
	)
	es, err := ReadDir(u, "d")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range es {
		if e.Name() == "x" {
			t.Errorf("ReadDir(d) lists x from a shadowed layer")
		}
	}
	sub, err := Sub(u, "d")
	if err != nil {
		t.Fatalf("Sub: %v", err)
	}
	if _, err := sub.Open("x"); err == nil {
		t.Errorf("Sub(d).Open(x) succeeded through a shadowing file")
	}
	if _, err := sub.Open("a"); err != nil {
		t.Errorf("Sub(d).Open(a): %v", err)
	}
}

// TestUnionL8ReadDirDoesNotMutateLayerError checks that ReadDir leaves the
// layer's own PathError untouched.
func TestUnionL8ReadDirDoesNotMutateLayerError(t *testing.T) {
	t.Parallel()
	orig := &PathError{Op: "stat", Path: "d", Err: errors.New("boom")}
	u := Union(Wrap("err", statErrFS{err: orig}))
	if _, err := ReadDir(u, "d"); err == nil {
		t.Fatal("want error")
	}
	if orig.Op != "stat" {
		t.Errorf("layer error mutated: Op = %q", orig.Op)
	}
}

type statErrFS struct{ err error }

func (s statErrFS) Open(string) (iofs.File, error)     { return nil, s.err }
func (s statErrFS) Stat(string) (iofs.FileInfo, error) { return nil, s.err }

// unsortedFS lists its root in reverse name order and repeats the first entry,
// which the Union must tolerate from a misbehaving layer.
type unsortedFS struct{ *Memory }

func (u unsortedFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	des, err := u.Memory.ReadDirContext(ctx, name)
	if err != nil || len(des) == 0 {
		return des, err
	}
	slices.Reverse(des)
	return append(des, des[0]), nil
}

func TestUnionReadDirMergesUnsortedLayers(t *testing.T) {
	t.Parallel()
	top := unsortedFS{NewMemory(map[string][]byte{"b": []byte("top"), "d": []byte("top"), "a": []byte("top")})}
	bottom := NewMemory(map[string][]byte{"c": []byte("bottom"), "b": []byte("bottom"), "e": []byte("bottom")})
	ents, err := Union(top, bottom).ReadDirContext(noCtx, ".")
	if err != nil {
		t.Fatalf("ReadDir(.) returned error: %v", err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if want := []string{"a", "b", "c", "d", "e"}; !slices.Equal(got, want) {
		t.Fatalf("ReadDir(.) = %q, want %q", got, want)
	}
	info, err := ents[1].Info()
	if err != nil || info.Size() != int64(len("top")) {
		t.Errorf("entry b: Info() = %v, %v; want the top layer's file (size 3)", info, err)
	}
}
