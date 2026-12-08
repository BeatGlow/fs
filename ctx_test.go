package fs

import (
	"bytes"
	"context"
	"errors"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
	"time"
)

// countFS counts the Context calls that reach the file system it wraps.
type countFS struct {
	FS
	calls int
}

func (c *countFS) OpenContext(ctx context.Context, name string) (File, error) {
	c.calls++
	return c.FS.OpenContext(ctx, name)
}

func (c *countFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	c.calls++
	return c.FS.StatContext(ctx, name)
}

func (c *countFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	c.calls++
	return c.FS.ReadDirContext(ctx, name)
}

func (c *countFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	c.calls++
	return c.FS.ReadFileContext(ctx, name)
}

// noSubFS hides every method of the FS it wraps except those of FS itself,
// so it has no Sub method.
type noSubFS struct{ FS }

// fixture is a file system holding "a.txt" ("alpha") and "d/b.txt" ("bee").
type fixture struct {
	name string
	fsys FS
}

var fixtureFiles = map[string][]byte{"a.txt": []byte("alpha"), "d/b.txt": []byte("bee")}

func prefixed(prefix string) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range fixtureFiles {
		out[prefix+k] = v
	}
	return out
}

func tempTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range fixtureFiles {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fixtures(t *testing.T) []fixture {
	t.Helper()
	root, err := OpenRoot(tempTree(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	mem := NewMemory
	sub := func(f FS, dir string) FS {
		s, err := Sub(f, dir)
		if err != nil {
			t.Fatalf("Sub(%q) error = %v", dir, err)
		}
		return s
	}
	mapFS := fstest.MapFS{"a.txt": {Data: []byte("alpha")}, "d/b.txt": {Data: []byte("bee")}}
	return []fixture{
		{"memory", mem(fixtureFiles)},
		{"memory sub", sub(mem(prefixed("x/")), "x")},
		{"wrap", Wrap("wrap", mapFS)},
		{"wrap sub", sub(Wrap("wrap", mapFS), ".")},
		{"dirfs", DirFS(tempTree(t))},
		{"root", root},
		{"root sub", sub(root, ".")},
		{"union", Union(mem(map[string][]byte{"a.txt": []byte("alpha")}), mem(map[string][]byte{"d/b.txt": []byte("bee")}))},
		{"union sub", sub(Union(mem(prefixed("x/"))), "x")},
		{"mount at dir", Mount(mem(map[string][]byte{"a.txt": []byte("alpha")}), "d", mem(map[string][]byte{"b.txt": []byte("bee")}))},
		{"mount above", Mount(mem(fixtureFiles), "d/e", mem(map[string][]byte{"c.txt": []byte("sea")}))},
		{"mount sub", sub(Mount(mem(prefixed("x/")), "y", mem(nil)), "x")},
		{"generic sub", sub(noSubFS{mem(prefixed("x/"))}, "x")},
		{"timeout", WithTimeout(mem(fixtureFiles), time.Minute)},
	}
}

func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func wantCanceled(t *testing.T, call string, err error) {
	t.Helper()
	var pe *PathError
	if !errors.Is(err, context.Canceled) || !errors.As(err, &pe) {
		t.Errorf("%s error = %#v; want *PathError wrapping context.Canceled", call, err)
	}
}

func TestFSContextMethods(t *testing.T) {
	t.Parallel()
	for _, fx := range fixtures(t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			fsys := fx.fsys
			for _, ctx := range []context.Context{nil, context.Background()} {
				got, err := fsys.ReadFileContext(ctx, "d/b.txt")
				if err != nil || string(got) != "bee" {
					t.Errorf("ReadFileContext(%v) = %q, %v; want bee", ctx, got, err)
				}
				fi, err := fsys.StatContext(ctx, "d/b.txt")
				if err != nil || fi.Size() != 3 || fi.Name() != "b.txt" {
					t.Errorf("StatContext(%v) = %v, %v", ctx, fi, err)
				}
				des, err := fsys.ReadDirContext(ctx, "d")
				if err != nil || len(des) == 0 || des[0].Name() != "b.txt" {
					t.Errorf("ReadDirContext(%v) = %v, %v", ctx, des, err)
				}
				f, err := fsys.OpenContext(ctx, "d/b.txt")
				if err != nil {
					t.Fatalf("OpenContext(%v) error = %v", ctx, err)
				}
				data, err := io.ReadAll(NewReader(ctx, f))
				if err != nil || string(data) != "bee" {
					t.Errorf("ReadAll(NewReader(%v)) = %q, %v", ctx, data, err)
				}
				if err := f.Close(); err != nil {
					t.Errorf("Close() = %v", err)
				}
			}
			if _, err := fsys.OpenContext(noCtx, "missing"); !errors.Is(err, ErrNotExist) {
				t.Errorf("OpenContext(missing) error = %v; want ErrNotExist", err)
			}
		})
	}
}

func TestFSCancelledContext(t *testing.T) {
	t.Parallel()
	for _, fx := range fixtures(t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			fsys, ctx := fx.fsys, canceled()
			_, err := fsys.OpenContext(ctx, "d/b.txt")
			wantCanceled(t, "OpenContext", err)
			_, err = fsys.StatContext(ctx, "d/b.txt")
			wantCanceled(t, "StatContext", err)
			_, err = fsys.ReadDirContext(ctx, "d")
			wantCanceled(t, "ReadDirContext", err)
			_, err = fsys.ReadFileContext(ctx, "d/b.txt")
			wantCanceled(t, "ReadFileContext", err)
			_, err = StatTypedContext(ctx, fsys, "d/b.txt")
			wantCanceled(t, "StatTypedContext", err)
		})
	}
}

func TestFileCancelledContext(t *testing.T) {
	t.Parallel()
	for _, fx := range fixtures(t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			ctx := canceled()
			f, err := fx.fsys.OpenContext(noCtx, "d/b.txt")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close() //nolint:errcheck // test
			_, err = f.ReadContext(ctx, make([]byte, 1))
			wantCanceled(t, "file ReadContext", err)
			_, err = f.ReadAtContext(ctx, make([]byte, 1), 0)
			wantCanceled(t, "file ReadAtContext", err)
			_, err = f.SeekContext(ctx, 0, io.SeekStart)
			wantCanceled(t, "file SeekContext", err)
			_, err = f.ReadDirContext(ctx, -1)
			wantCanceled(t, "file ReadDirContext", err)

			d, err := fx.fsys.OpenContext(noCtx, "d")
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close() //nolint:errcheck // test
			_, err = d.ReadContext(ctx, make([]byte, 1))
			wantCanceled(t, "dir ReadContext", err)
			_, err = d.ReadAtContext(ctx, make([]byte, 1), 0)
			wantCanceled(t, "dir ReadAtContext", err)
			_, err = d.SeekContext(ctx, 0, io.SeekStart)
			wantCanceled(t, "dir SeekContext", err)
			_, err = d.ReadDirContext(ctx, -1)
			wantCanceled(t, "dir ReadDirContext", err)
		})
	}
}

func TestFileInvalidOperations(t *testing.T) {
	t.Parallel()
	for _, fx := range fixtures(t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			f, err := fx.fsys.OpenContext(noCtx, "d/b.txt")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close() //nolint:errcheck // test
			d, err := fx.fsys.OpenContext(noCtx, "d")
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close() //nolint:errcheck // test

			tests := []struct {
				name string
				call func() error
			}{
				{"ReadDirContext on file", func() error { _, err := f.ReadDirContext(noCtx, -1); return err }},
				{"ReadAtContext on dir", func() error { _, err := d.ReadAtContext(noCtx, make([]byte, 1), 0); return err }},
				{"SeekContext on dir", func() error { _, err := d.SeekContext(noCtx, 0, io.SeekStart); return err }},
				{"ReadAt on dir", func() error { _, err := d.(io.ReaderAt).ReadAt(make([]byte, 1), 0); return err }},
				{"Seek on dir", func() error { _, err := d.(io.Seeker).Seek(0, io.SeekStart); return err }},
			}
			for _, tt := range tests {
				err := tt.call()
				var pe *PathError
				if !errors.Is(err, ErrInvalid) || !errors.As(err, &pe) {
					t.Errorf("%s error = %#v; want *PathError wrapping ErrInvalid", tt.name, err)
				}
			}
			if _, err := d.Read(make([]byte, 1)); err == nil {
				t.Error("Read on a directory succeeded; want an error")
			}
			if _, err := d.ReadContext(noCtx, make([]byte, 1)); err == nil {
				t.Error("ReadContext on a directory succeeded; want an error")
			}
			if _, ok := f.(ReadDirFile); ok {
				t.Error("regular file implements ReadDirFile; want only directories to")
			}
		})
	}
}

func TestFilePlainMethods(t *testing.T) {
	t.Parallel()
	for _, fx := range fixtures(t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			if err := fstest.TestFS(fx.fsys, "a.txt", "d/b.txt"); err != nil {
				t.Errorf("fstest.TestFS() = %v", err)
			}
			f, err := fx.fsys.Open("d/b.txt")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close() //nolint:errcheck // test
			if _, ok := f.(File); !ok {
				t.Fatalf("Open returned %T; want a File", f)
			}
			ra, ok1 := f.(io.ReaderAt)
			sk, ok2 := f.(io.Seeker)
			if !ok1 || !ok2 {
				t.Fatalf("file %T: io.ReaderAt = %v, io.Seeker = %v; want both", f, ok1, ok2)
			}
			buf := make([]byte, 2)
			if n, err := ra.ReadAt(buf, 1); n != 2 || err != nil || string(buf) != "ee" {
				t.Errorf("ReadAt(1) = %d, %q, %v; want ee", n, buf, err)
			}
			if pos, err := sk.Seek(-1, io.SeekEnd); pos != 2 || err != nil {
				t.Errorf("Seek(-1, End) = %d, %v; want 2", pos, err)
			}
			if n, err := f.Read(buf); n != 1 || err != nil || buf[0] != 'e' {
				t.Errorf("Read() = %d, %q, %v; want e", n, buf[:n], err)
			}
			d, err := fx.fsys.Open("d")
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close() //nolint:errcheck // test
			rd, ok := d.(ReadDirFile)
			if !ok {
				t.Fatalf("dir %T does not implement ReadDirFile", d)
			}
			des, err := rd.ReadDir(-1)
			if err != nil || len(des) == 0 {
				t.Errorf("ReadDir(-1) = %v, %v", des, err)
			}
		})
	}
}

func TestCancelledContextDoesNoWork(t *testing.T) {
	t.Parallel()
	base := &countFS{FS: NewMemory(map[string][]byte{"a.txt": []byte("x"), "d/b.txt": []byte("y")})}
	views := map[string]FS{
		"union":  Union(base),
		"mount":  Mount(base, "m", NewMemory(nil)),
		"mount2": Mount(NewMemory(nil), "m", base),
		"wrap":   Wrap("w", &plainView{base}),
	}
	for name, fsys := range views {
		t.Run(name, func(t *testing.T) {
			before := base.calls
			ctx := canceled()
			_, _ = fsys.OpenContext(ctx, "a.txt")
			_, _ = fsys.StatContext(ctx, "a.txt")
			_, _ = fsys.ReadDirContext(ctx, ".")
			_, _ = fsys.ReadFileContext(ctx, "a.txt")
			if base.calls != before {
				t.Errorf("underlying calls = %d; want %d (none with a cancelled context)", base.calls-before, 0)
			}
		})
	}
}

// plainView exposes only the io/fs methods of an FS, so that Wrap has to
// adapt it.
type plainView struct{ f FS }

func (p *plainView) Open(name string) (iofs.File, error) { return p.f.Open(name) }

func TestContextPassesToLayers(t *testing.T) {
	t.Parallel()
	ctx := context.WithValue(context.Background(), key{}, "v")
	probe := &probeFS{FS: NewMemory(map[string][]byte{"a.txt": []byte("x"), "d/b.txt": []byte("y")})}
	views := map[string]FS{
		"union": Union(probe),
		"mount": Mount(NewMemory(nil), "m", probe),
		"sub":   &subFS{parent: probe, dir: "d"},
	}
	for name, fsys := range views {
		t.Run(name, func(t *testing.T) {
			probe.reset()
			path := "a.txt"
			switch name {
			case "mount":
				path = "m/a.txt"
			case "sub":
				path = "b.txt"
			}
			if _, err := fsys.OpenContext(ctx, path); err != nil {
				t.Fatal(err)
			}
			if _, err := fsys.StatContext(ctx, path); err != nil {
				t.Fatal(err)
			}
			if _, err := fsys.ReadFileContext(ctx, path); err != nil {
				t.Fatal(err)
			}
			if _, err := StatTypedContext(ctx, fsys, path); err != nil {
				t.Fatal(err)
			}
			if probe.seen == 0 || probe.other != 0 {
				t.Errorf("layer saw %d calls with our context and %d with another", probe.seen, probe.other)
			}
		})
	}
}

// probeFS records whether the contexts it receives carry the test's value.
type probeFS struct {
	FS
	seen, other int
}

type key struct{}

func (p *probeFS) reset() { p.seen, p.other = 0, 0 }

func (p *probeFS) note(ctx context.Context) {
	if ctx != nil && ctx.Value(key{}) != nil {
		p.seen++
	} else {
		p.other++
	}
}

func (p *probeFS) OpenContext(ctx context.Context, name string) (File, error) {
	p.note(ctx)
	return p.FS.OpenContext(ctx, name)
}

func (p *probeFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	p.note(ctx)
	return p.FS.StatContext(ctx, name)
}

func (p *probeFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	p.note(ctx)
	return p.FS.ReadFileContext(ctx, name)
}

func TestNilContextIsBackground(t *testing.T) {
	t.Parallel()
	if got := orBackground(nil); got != context.Background() { //nolint:staticcheck // nil is the point
		t.Errorf("orBackground(nil) = %v; want context.Background()", got)
	}
	ctx := context.WithValue(context.Background(), key{}, 1)
	if got := orBackground(ctx); got != ctx {
		t.Errorf("orBackground(ctx) = %v; want ctx unchanged", got)
	}
}

// --- Reader ---

func openMem(t *testing.T, data []byte) File {
	t.Helper()
	f, err := NewMemory(map[string][]byte{"f": data}).OpenContext(noCtx, "f")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestReaderIO(t *testing.T) {
	t.Parallel()
	big := bytes.Repeat([]byte("0123456789"), 10_000) // larger than one chunk
	tests := []struct {
		name string
		data []byte
		run  func(t *testing.T, r *Reader, data []byte)
	}{
		{"io.Copy", big, func(t *testing.T, r *Reader, data []byte) {
			var dst bytes.Buffer
			n, err := io.Copy(&dst, r)
			if err != nil || n != int64(len(data)) || !bytes.Equal(dst.Bytes(), data) {
				t.Errorf("io.Copy = %d, %v; want %d bytes equal to the file", n, err, len(data))
			}
		}},
		{"io.ReadFull", big, func(t *testing.T, r *Reader, data []byte) {
			buf := make([]byte, 1000)
			if n, err := io.ReadFull(r, buf); err != nil || n != 1000 || !bytes.Equal(buf, data[:1000]) {
				t.Errorf("io.ReadFull = %d, %v", n, err)
			}
		}},
		{"io.ReadFull short", []byte("abc"), func(t *testing.T, r *Reader, _ []byte) {
			if n, err := io.ReadFull(r, make([]byte, 10)); n != 3 || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("io.ReadFull = %d, %v; want 3, ErrUnexpectedEOF", n, err)
			}
		}},
		{"io.NewSectionReader", big, func(t *testing.T, r *Reader, data []byte) {
			sr := io.NewSectionReader(r, 100, 50)
			got, err := io.ReadAll(sr)
			if err != nil || !bytes.Equal(got, data[100:150]) {
				t.Errorf("SectionReader read = %q, %v", got, err)
			}
		}},
		{"Seek", big, func(t *testing.T, r *Reader, data []byte) {
			if pos, err := r.Seek(-5, io.SeekEnd); err != nil || pos != int64(len(data)-5) {
				t.Fatalf("Seek(-5, End) = %d, %v", pos, err)
			}
			got, _ := io.ReadAll(r)
			if !bytes.Equal(got, data[len(data)-5:]) {
				t.Errorf("read after Seek = %q", got)
			}
			if _, err := r.Seek(-1, io.SeekStart); !errors.Is(err, ErrInvalid) {
				t.Errorf("Seek(-1, Start) error = %v; want ErrInvalid", err)
			}
		}},
		{"ReadAt", big, func(t *testing.T, r *Reader, data []byte) {
			buf := make([]byte, 4)
			if n, err := r.ReadAt(buf, 7); err != nil || n != 4 || !bytes.Equal(buf, data[7:11]) {
				t.Errorf("ReadAt(7) = %d, %q, %v", n, buf, err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := openMem(t, tt.data)
			defer f.Close() //nolint:errcheck // test
			tt.run(t, NewReader(noCtx, f), tt.data)
		})
	}
}

// scriptFile is a File that serves data and records how it was read.
type scriptFile struct {
	File
	data      []byte
	off       int
	reads     []int // len(p) of every ReadContext call
	cancel    func()
	cancelAt  int // cancel after this many reads (0: never)
	readErr   error
	preferred int
}

func (f *scriptFile) PreferredReadSize() int { return f.preferred }

func (f *scriptFile) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, &PathError{Op: "read", Path: "script", Err: err}
	}
	f.reads = append(f.reads, len(p))
	if f.cancelAt > 0 && len(f.reads) == f.cancelAt {
		f.cancel()
	}
	if f.readErr != nil && f.off >= len(f.data)/2 {
		return 0, f.readErr
	}
	if f.off >= len(f.data) {
		return 0, io.EOF
	}
	n := copy(p, f.data[f.off:min(len(f.data), f.off+8)]) // short reads
	f.off += n
	return n, nil
}

func TestReaderCancelMidCopy(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &scriptFile{data: bytes.Repeat([]byte("x"), 1000), cancel: cancel, cancelAt: 3, preferred: 16}
	var dst bytes.Buffer
	n, err := io.Copy(&dst, NewReader(ctx, f))
	wantCanceled(t, "io.Copy", err)
	if n != 24 || int64(dst.Len()) != n {
		t.Errorf("io.Copy copied %d bytes (buffer %d); want 24, the three reads before cancellation", n, dst.Len())
	}
	if len(f.reads) != 3 {
		t.Errorf("file saw %d reads; want 3 (the fourth sees the cancelled context)", len(f.reads))
	}
}

func TestReaderPreferredReadSize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		preferred int
		want      int
	}{
		{"default", 0, defaultChunk},
		{"negative", -1, defaultChunk},
		{"preferred", 100 << 10, 100 << 10},
		{"L2 too small", 100, minChunk},
		{"L2 too large", 1 << 30, maxChunk},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &scriptFile{data: []byte("abc"), preferred: tt.preferred}
			if _, err := NewReader(noCtx, f).WriteTo(io.Discard); err != nil {
				t.Fatal(err)
			}
			if f.reads[0] != tt.want {
				t.Errorf("first read buffer = %d; want %d", f.reads[0], tt.want)
			}
		})
	}
	// A File without PreferredReadSize uses the default too.
	f := &countingFile{File: openMem(t, bytes.Repeat([]byte("z"), 70_000))}
	if _, err := NewReader(noCtx, f).WriteTo(io.Discard); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.sizes[:2], []int{defaultChunk, defaultChunk}) {
		t.Errorf("read sizes = %v; want 32 KiB chunks", f.sizes)
	}
}

type countingFile struct {
	File
	sizes []int
}

func (f *countingFile) ReadContext(ctx context.Context, p []byte) (int, error) {
	f.sizes = append(f.sizes, len(p))
	return f.File.ReadContext(ctx, p)
}

type limitedWriter struct{ n int }

func (w *limitedWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		return w.n, nil // short write without error
	}
	return len(p), nil
}

type failWriter struct{}

var errWrite = errors.New("write failed")

func (failWriter) Write([]byte) (int, error) { return 0, errWrite }

func TestReaderWriteToErrors(t *testing.T) {
	t.Parallel()
	errRead := errors.New("read failed")
	tests := []struct {
		name string
		file func() File
		w    io.Writer
		want error
	}{
		{"short write", func() File { return &scriptFile{data: []byte("abcdef")} }, &limitedWriter{n: 2}, io.ErrShortWrite},
		{"write error", func() File { return &scriptFile{data: []byte("abcdef")} }, failWriter{}, errWrite},
		{"read error", func() File { return &scriptFile{data: bytes.Repeat([]byte("a"), 64), readErr: errRead} }, io.Discard, errRead},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewReader(noCtx, tt.file()).WriteTo(tt.w); !errors.Is(err, tt.want) {
				t.Errorf("WriteTo error = %v; want %v", err, tt.want)
			}
		})
	}
}

// --- Wrap ---

// bareFile has only the io/fs.File methods.
type bareFile struct{ r io.Reader }

func (bareFile) Stat() (FileInfo, error)      { return fstest.MapFS{"f": {}}.Stat("f") }
func (b bareFile) Read(p []byte) (int, error) { return b.r.Read(p) }
func (bareFile) Close() error                 { return nil }

// bareDir is a directory with only the io/fs.ReadDirFile methods.
type bareDir struct{ bareFile }

func (bareDir) Read([]byte) (int, error) { return 0, io.EOF }

func (bareDir) Stat() (FileInfo, error)         { return fstest.MapFS{"d/x": {}}.Stat("d") }
func (bareDir) ReadDir(int) ([]DirEntry, error) { return nil, nil }

type errStatFile struct{ closed *bool }

var errStat = errors.New("stat failed")

func (errStatFile) Stat() (FileInfo, error)  { return nil, errStat }
func (errStatFile) Read([]byte) (int, error) { return 0, io.EOF }
func (e errStatFile) Close() error           { *e.closed = true; return nil }

// bareFS opens the files named f (regular), d (directory), s (stat fails).
type bareFS struct{ closed *bool }

func (b bareFS) Open(name string) (iofs.File, error) {
	switch name {
	case "f":
		return bareFile{bytes.NewReader([]byte("data"))}, nil
	case "d":
		return bareDir{}, nil
	case "s":
		return errStatFile(b), nil
	}
	return nil, &PathError{Op: "open", Path: name, Err: ErrNotExist}
}

func TestWrapFallbacks(t *testing.T) {
	t.Parallel()
	var closed bool
	w := Wrap("bare", bareFS{&closed})

	f, err := w.OpenContext(noCtx, "f")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadAtContext(noCtx, make([]byte, 1), 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReadAtContext without io.ReaderAt error = %v; want ErrInvalid", err)
	}
	if _, err := f.SeekContext(noCtx, 0, io.SeekStart); !errors.Is(err, ErrInvalid) {
		t.Errorf("SeekContext without io.Seeker error = %v; want ErrInvalid", err)
	}
	if _, err := f.ReadDirContext(noCtx, -1); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReadDirContext on file error = %v; want ErrInvalid", err)
	}
	if got, err := io.ReadAll(NewReader(noCtx, f)); err != nil || string(got) != "data" {
		t.Errorf("read = %q, %v", got, err)
	}
	if _, err := f.Stat(); err != nil {
		t.Errorf("Stat() = %v", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("Close() = %v", err)
	}

	d, err := w.OpenContext(noCtx, "d")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(ReadDirFile); !ok {
		t.Errorf("wrapped directory %T is not a ReadDirFile", d)
	}
	if _, err := d.ReadDirContext(noCtx, -1); err != nil {
		t.Errorf("ReadDirContext on dir error = %v", err)
	}
	if _, err := d.ReadContext(noCtx, make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("dir ReadContext error = %v; want the underlying error (EOF)", err)
	}
	if _, err := d.Stat(); err != nil {
		t.Errorf("dir Stat() = %v", err)
	}
	if err := d.Close(); err != nil {
		t.Errorf("dir Close() = %v", err)
	}

	if _, err := w.OpenContext(noCtx, "s"); !errors.Is(err, errStat) || !closed {
		t.Errorf("OpenContext(stat fails) error = %v, closed = %v; want errStat and a closed file", err, closed)
	}
	if _, err := w.Open("nope"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Open(nope) error = %v; want ErrNotExist", err)
	}
}

func TestWrapKeepsFS(t *testing.T) {
	t.Parallel()
	m := NewMemory(nil)
	if got := Wrap("x", m); got != FS(m) {
		t.Errorf("Wrap(FS) = %v; want the same FS", got)
	}
	// A plain FS that opens our own File types passes them through.
	w := Wrap("view", &plainView{NewMemory(fixtureFiles)})
	f, err := w.OpenContext(noCtx, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.(*memFile); !ok {
		t.Errorf("OpenContext returned %T; want the underlying *memFile unwrapped", f)
	}
	sub, err := w.(SubFS).Sub("d")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := sub.(FS); !ok || got.Type() != "view" {
		t.Errorf("Sub = %T; want an FS of type view", sub)
	}
	if _, err := w.(SubFS).Sub("../x"); err == nil {
		t.Error("Sub(../x) succeeded; want an error")
	}
}

// --- Sub ---

func TestSub(t *testing.T) {
	t.Parallel()
	base := noSubFS{NewMemory(prefixed("x/"))}
	if _, err := Sub(base, "../x"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Sub(invalid) error = %v; want ErrInvalid", err)
	}
	if got, err := Sub(base, "."); err != nil || got != FS(base) {
		t.Errorf("Sub(.) = %v, %v; want the FS itself", got, err)
	}
	if _, err := Sub(Union(NewMemory(nil)), "nope"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Sub(missing) error = %v; want ErrNotExist", err)
	}
	sub, err := Sub(base, "x/d")
	if err != nil {
		t.Fatal(err)
	}
	if sub.Type() != "memory" {
		t.Errorf("Type() = %q; want memory", sub.Type())
	}
	tests := []struct {
		name string
		call func() error
	}{
		{"Open", func() error { _, err := sub.Open("nope"); return err }},
		{"Stat", func() error { _, err := sub.(StatFS).Stat("nope"); return err }},
		{"ReadDir", func() error { _, err := sub.(ReadDirFS).ReadDir("nope"); return err }},
		{"ReadFile", func() error { _, err := sub.(ReadFileFS).ReadFile("nope"); return err }},
	}
	for _, tt := range tests {
		err := tt.call()
		var pe *PathError
		if !errors.Is(err, ErrNotExist) || !errors.As(err, &pe) || pe.Path != "nope" {
			t.Errorf("%s(nope) error = %#v; want *PathError for nope wrapping ErrNotExist", tt.name, err)
		}
	}
	for _, name := range []string{"/abs", "../up"} {
		if _, err := sub.OpenContext(noCtx, name); !errors.Is(err, ErrInvalid) {
			t.Errorf("OpenContext(%q) error = %v; want ErrInvalid", name, err)
		}
		if _, err := sub.StatContext(noCtx, name); !errors.Is(err, ErrInvalid) {
			t.Errorf("StatContext(%q) error = %v; want ErrInvalid", name, err)
		}
		if _, err := sub.ReadDirContext(noCtx, name); !errors.Is(err, ErrInvalid) {
			t.Errorf("ReadDirContext(%q) error = %v; want ErrInvalid", name, err)
		}
		if _, err := sub.ReadFileContext(noCtx, name); !errors.Is(err, ErrInvalid) {
			t.Errorf("ReadFileContext(%q) error = %v; want ErrInvalid", name, err)
		}
	}
	if b, err := ReadFile(sub, "b.txt"); err != nil || string(b) != "bee" {
		t.Errorf("ReadFile(b.txt) = %q, %v", b, err)
	}
	if fi, err := Stat(sub, "."); err != nil || !fi.IsDir() {
		t.Errorf("Stat(.) = %v, %v; want a directory", fi, err)
	}
}

// --- WithTimeout ---

// blockFS blocks every Context call until its context is done.
type blockFS struct{ FS }

func (b blockFS) OpenContext(ctx context.Context, name string) (File, error) {
	f, err := b.FS.OpenContext(ctx, name)
	if err != nil {
		return nil, err
	}
	return blockFile{f}, nil
}

func (blockFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	return nil, waitDone(ctx, "stat", name)
}

func (blockFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	return nil, waitDone(ctx, "readdir", name)
}

func (blockFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	return nil, waitDone(ctx, "readfile", name)
}

type blockFile struct{ File }

func (b blockFile) ReadContext(ctx context.Context, _ []byte) (int, error) {
	return 0, waitDone(ctx, "read", "f")
}

func (b blockFile) ReadAtContext(ctx context.Context, _ []byte, _ int64) (int, error) {
	return 0, waitDone(ctx, "read", "f")
}

func (b blockFile) SeekContext(ctx context.Context, _ int64, _ int) (int64, error) {
	return 0, waitDone(ctx, "seek", "f")
}

func (b blockFile) ReadDirContext(ctx context.Context, _ int) ([]DirEntry, error) {
	return nil, waitDone(ctx, "readdir", "f")
}

func waitDone(ctx context.Context, op, name string) error {
	if ctx == nil {
		return errors.New("blocked forever: nil context")
	}
	<-ctx.Done()
	return &PathError{Op: op, Path: name, Err: ctx.Err()}
}

func TestWithTimeout(t *testing.T) {
	t.Parallel()
	mem := NewMemory(fixtureFiles)
	if got := WithTimeout(mem, 0); got != FS(mem) {
		t.Errorf("WithTimeout(f, 0) = %v; want f unchanged", got)
	}
	if got := WithTimeout(mem, -time.Second); got != FS(mem) {
		t.Errorf("WithTimeout(f, <0) = %v; want f unchanged", got)
	}

	v := WithTimeout(blockFS{mem}, 20*time.Millisecond)
	if v.Type() != "memory" {
		t.Errorf("Type() = %q; want memory", v.Type())
	}
	timeouts := []struct {
		name string
		call func() error
	}{
		{"Stat", func() error { _, err := v.(StatFS).Stat("a.txt"); return err }},
		{"StatContext", func() error { _, err := v.StatContext(noCtx, "a.txt"); return err }},
		{"StatTyped", func() error { _, err := StatTyped(v, "a.txt"); return err }},
		{"ReadDir", func() error { _, err := v.(ReadDirFS).ReadDir("d"); return err }},
		{"ReadFile", func() error { _, err := v.(ReadFileFS).ReadFile("a.txt"); return err }},
	}
	f, err := v.OpenContext(noCtx, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	timeouts = append(timeouts, []struct {
		name string
		call func() error
	}{
		{"Read", func() error { _, err := f.Read(make([]byte, 1)); return err }},
		{"ReadAt", func() error { _, err := f.(io.ReaderAt).ReadAt(make([]byte, 1), 0); return err }},
		{"Seek", func() error { _, err := f.(io.Seeker).Seek(0, io.SeekStart); return err }},
		{"ReadDirContext", func() error { _, err := f.ReadDirContext(noCtx, 1); return err }},
	}...)
	for _, tt := range timeouts {
		if err := tt.call(); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s error = %v; want DeadlineExceeded", tt.name, err)
		}
	}

	// A non-nil context is used as is, so cancelling it wins over the timeout.
	long := WithTimeout(blockFS{mem}, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := long.StatContext(ctx, "a.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("StatContext(cancelled) error = %v; want Canceled", err)
	}
	if _, err := f.ReadContext(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadContext(cancelled) error = %v; want Canceled", err)
	}
}

func TestWithTimeoutSubAndTypes(t *testing.T) {
	t.Parallel()
	v := WithTimeout(blockFS{NewMemory(prefixed("x/"))}, 20*time.Millisecond)
	sub, err := v.(SubFS).Sub("x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.(FS).StatContext(noCtx, "a.txt"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Sub result StatContext error = %v; want DeadlineExceeded (timeout kept)", err)
	}
	if _, err := v.(SubFS).Sub("../x"); err == nil {
		t.Error("Sub(../x) succeeded; want an error")
	}

	d, err := WithTimeout(NewMemory(fixtureFiles), time.Minute).Open("d")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(ReadDirFile); !ok {
		t.Errorf("directory %T lost ReadDirFile", d)
	}
	if _, err := WithTimeout(NewMemory(nil), time.Minute).Open("nope"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Open(nope) error = %v; want ErrNotExist", err)
	}
}

func TestWithTimeoutKeepsIdentity(t *testing.T) {
	t.Parallel()
	u := Union(NewMemory(fixtureFiles), Wrap("other", fstest.MapFS{"z": {}}))
	v := WithTimeout(u, time.Minute)
	fi, err := StatTyped(v, "z")
	if err != nil || fi.FSType() != "other" {
		t.Errorf("StatTyped(z) = %v, %v; want FSType other", fi, err)
	}
	fi, err = StatTyped(WithTimeout(Wrap("plain", fstest.MapFS{"z": {}}), time.Minute), "z")
	if err != nil || fi.FSType() != "plain" {
		t.Errorf("StatTyped on plain FS = %v, %v; want FSType plain", fi, err)
	}
}
