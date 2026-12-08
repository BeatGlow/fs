package fs

import (
	"errors"
	"io"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func testMem() *Memory {
	return NewMemory(map[string][]byte{
		"a.txt":         []byte("alpha"),
		"sub/b.txt":     []byte("bravo"),
		"sub/deep/c.md": []byte("charlie"),
	})
}

func TestMemoryConformance(t *testing.T) {
	t.Parallel()
	m := testMem()
	sub, err := m.Sub("sub")
	if err != nil {
		t.Fatal(err)
	}
	deep, err := Sub(sub.(FS), "deep")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		fsys   FS
		expect []string
	}{
		{"root", m, []string{"a.txt", "sub/b.txt", "sub/deep/c.md"}},
		{"sub", sub.(FS), []string{"b.txt", "deep/c.md"}},
		{"deep", deep, []string{"c.md"}},
		{"empty", NewMemory(nil), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.fsys.Type() != "memory" {
				t.Errorf("Type = %q", tt.fsys.Type())
			}
			if err := fstest.TestFS(tt.fsys, tt.expect...); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMemoryInvalidNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", ".", "/abs", "a/../b", "a//b", "a/", "../x"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("no panic for %q", name)
				}
			}()
			NewMemory(map[string][]byte{name: nil})
		})
	}
	t.Run("file-as-dir", func(t *testing.T) {
		t.Parallel()
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		NewMemory(map[string][]byte{"a": nil, "a/b": nil})
	})
}

func TestMemoryModes(t *testing.T) {
	t.Parallel()
	mt := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	m := NewMemoryFromFiles(map[string]*MemoryFile{
		"x/run.sh": {Data: []byte("#!"), Mode: 0o755, ModTime: mt},
		"x/plain":  {Data: []byte("p")},
		"emptydir": {Mode: ModeDir | 0o700, ModTime: mt},
	})
	tests := []struct {
		name  string
		mode  FileMode
		dir   bool
		mtime time.Time
		size  int64
	}{
		{"x/run.sh", 0o755, false, mt, 2},
		{"x/plain", 0o444, false, time.Time{}, 1},
		{"emptydir", ModeDir | 0o700, true, mt, 0},
		{"x", ModeDir | 0o555, true, time.Time{}, 0},
		{".", ModeDir | 0o555, true, time.Time{}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi, err := m.Stat(tt.name)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode() != tt.mode || fi.IsDir() != tt.dir || !fi.ModTime().Equal(tt.mtime) || fi.Size() != tt.size {
				t.Errorf("got mode=%v dir=%v mtime=%v size=%d", fi.Mode(), fi.IsDir(), fi.ModTime(), fi.Size())
			}
		})
	}
	if err := fstest.TestFS(m, "x/run.sh", "x/plain", "emptydir"); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryCopiesData(t *testing.T) {
	t.Parallel()
	in := []byte("hello")
	m := NewMemory(map[string][]byte{"f": in})
	in[0] = 'X'
	got, _ := m.ReadFile("f")
	if string(got) != "hello" {
		t.Fatalf("input aliasing: %q", got)
	}
	got[0] = 'Y'
	again, _ := m.ReadFile("f")
	if string(again) != "hello" {
		t.Fatalf("output aliasing: %q", again)
	}
}

func TestMemoryErrors(t *testing.T) {
	t.Parallel()
	m := testMem()
	if _, err := m.Open("missing"); !errors.Is(err, ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err := m.Open("/a.txt"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid: %v", err)
	}
	if _, err := m.ReadFile("sub"); err == nil {
		t.Error("ReadFile on dir succeeded")
	}
	if _, err := m.ReadDir("a.txt"); err == nil {
		t.Error("ReadDir on file succeeded")
	}
	if _, err := m.Sub("a.txt"); err == nil {
		t.Error("Sub on file succeeded")
	}
	if _, err := m.Sub("nope"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Sub missing: %v", err)
	}
}

func TestMemoryFileOps(t *testing.T) {
	t.Parallel()
	m := testMem()
	f, err := m.Open("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	rs := f.(io.ReadSeeker)
	if _, err := rs.Seek(2, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rs)
	if string(b) != "pha" {
		t.Errorf("after seek: %q", b)
	}
	if pos, _ := rs.Seek(-2, io.SeekEnd); pos != 3 {
		t.Errorf("SeekEnd pos %d", pos)
	}
	if _, err := rs.Seek(-100, io.SeekCurrent); err == nil {
		t.Error("negative seek ok")
	}
	buf := make([]byte, 3)
	n, err := f.(io.ReaderAt).ReadAt(buf, 3)
	if n != 2 || !errors.Is(err, io.EOF) || string(buf[:n]) != "ha" {
		t.Errorf("ReadAt = %d %v %q", n, err, buf[:n])
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Read(buf); !errors.Is(err, ErrClosed) {
		t.Errorf("read after close: %v", err)
	}
	if _, err := f.Stat(); !errors.Is(err, ErrClosed) {
		t.Errorf("stat after close: %v", err)
	}
	if err := f.Close(); !errors.Is(err, ErrClosed) {
		t.Errorf("double close: %v", err)
	}
}

func TestMemDirPagination(t *testing.T) {
	t.Parallel()
	m := NewMemory(map[string][]byte{"d/a": nil, "d/b": nil, "d/c": nil})
	tests := []struct {
		name string
		n    int
		want [][]string
		eof  bool
	}{
		{"all", -1, [][]string{{"a", "b", "c"}}, false},
		{"zero", 0, [][]string{{"a", "b", "c"}}, false},
		{"two", 2, [][]string{{"a", "b"}, {"c"}}, true},
		{"exact", 3, [][]string{{"a", "b", "c"}}, true},
		{"big", 10, [][]string{{"a", "b", "c"}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := m.Open("d")
			if err != nil {
				t.Fatal(err)
			}
			d := f.(ReadDirFile)
			for _, want := range tt.want {
				es, err := d.ReadDir(tt.n)
				if err != nil {
					t.Fatalf("err %v", err)
				}
				var got []string
				for _, e := range es {
					got = append(got, e.Name())
				}
				if len(got) != len(want) {
					t.Fatalf("got %v want %v", got, want)
				}
				for i := range got {
					if got[i] != want[i] {
						t.Fatalf("got %v want %v", got, want)
					}
				}
			}
			es, err := d.ReadDir(tt.n)
			if tt.eof {
				if !errors.Is(err, io.EOF) || len(es) != 0 {
					t.Errorf("want EOF, got %v %v", es, err)
				}
			} else if err != nil || len(es) != 0 {
				t.Errorf("n<=0 after end: %v %v", es, err)
			}
			if _, err := d.Read(nil); err == nil {
				t.Error("Read on dir ok")
			}
			_ = d.Close()
			if _, err := d.ReadDir(1); !errors.Is(err, ErrClosed) {
				t.Errorf("after close: %v", err)
			}
		})
	}
}

func TestMemoryConcurrent(t *testing.T) {
	t.Parallel()
	m := testMem()
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if b, err := ReadFile(m, "sub/b.txt"); err != nil || string(b) != "bravo" {
					t.Errorf("ReadFile: %q %v", b, err)
					return
				}
				if _, err := ReadDir(m, "sub"); err != nil {
					t.Error(err)
					return
				}
				s, err := Sub(m, "sub")
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := Stat(s, "deep/c.md"); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
