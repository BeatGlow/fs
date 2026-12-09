package fs

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func benchFlat(n int) *Memory {
	files := make(map[string][]byte, n)
	for i := range n {
		files["f"+strconv.Itoa(i)] = []byte("hello world, this is file content")
	}
	return NewMemory(files)
}

func BenchmarkMemory(b *testing.B) {
	small, big := benchFlat(10), benchFlat(1000)
	b.Run("Open", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			f, err := small.Open("f5")
			if err != nil {
				b.Fatal(err)
			}
			_ = f.Close()
		}
	})
	b.Run("Stat", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := small.Stat("f5"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StatMiss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = small.Stat("nope")
		}
	})
	for _, c := range []struct {
		name string
		m    *Memory
	}{{"ReadDir10", small}, {"ReadDir1000", big}} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.m.ReadDir("."); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("ReadAt", func(b *testing.B) {
		f, _ := small.OpenContext(nil, "f5") //nolint:staticcheck // nil ctx is valid here
		buf := make([]byte, 16)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := f.ReadAtContext(nil, buf, 3); err != nil { //nolint:staticcheck
				b.Fatal(err)
			}
		}
	})
	b.Run("New10000", func(b *testing.B) {
		files := make(map[string][]byte, 10000)
		for i := range 10000 {
			files[fmt.Sprintf("d%02d/f%05d", i%100, i)] = []byte("x")
		}
		b.ReportAllocs()
		for b.Loop() {
			NewMemory(files)
		}
	})
}

func benchUnion() FS {
	mk := func(prefix string, n int) *Memory {
		files := make(map[string][]byte, n)
		for i := range n {
			files[fmt.Sprintf("dir/%s%04d", prefix, i)] = []byte("x")
		}
		return NewMemory(files)
	}
	return Union(mk("a", 1000), mk("b", 1000), mk("c", 1000))
}

func BenchmarkUnion(b *testing.B) {
	u := benchUnion()
	b.Run("StatHitLayer1", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := u.StatContext(noCtx, "dir/a0005"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StatHitLayer3", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := u.StatContext(noCtx, "dir/c0005"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StatMiss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = u.StatContext(noCtx, "dir/nope")
		}
	})
	b.Run("StatMissDeep", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = u.StatContext(noCtx, "dir/sub/deeper/nope")
		}
	})
	b.Run("Open", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			f, err := u.Open("dir/b0005")
			if err != nil {
				b.Fatal(err)
			}
			_ = f.Close()
		}
	})
	b.Run("ReadDirMerge3x1000", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ents, err := u.ReadDirContext(noCtx, "dir")
			if err != nil || len(ents) != 3000 {
				b.Fatal(err, len(ents))
			}
		}
	})
}

func BenchmarkMount(b *testing.B) {
	for _, n := range []int{1, 10, 100} {
		b.Run(fmt.Sprintf("mounts=%d", n), func(b *testing.B) {
			var fsys FS = benchFlat(10)
			leaf := benchFlat(10)
			for i := range n {
				fsys = Mount(fsys, fmt.Sprintf("mnt/m%03d/sub", i), leaf)
			}
			deep := fmt.Sprintf("mnt/m%03d/sub/f5", n/2)
			b.Run("Stat", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := fsys.StatContext(noCtx, deep); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("StatBase", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := fsys.StatContext(noCtx, "f5"); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Open", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					f, err := fsys.Open(deep)
					if err != nil {
						b.Fatal(err)
					}
					_ = f.Close()
				}
			})
			b.Run("ReadDirSynth", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := fsys.ReadDirContext(noCtx, "mnt"); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}

func BenchmarkRoot(b *testing.B) {
	dir := b.TempDir()
	for i := range 100 {
		if err := os.WriteFile(filepath.Join(dir, "f"+strconv.Itoa(i)), []byte("hello world"), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "big"), make([]byte, 256<<10), 0o644); err != nil {
		b.Fatal(err)
	}
	r, err := OpenRoot(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b.Run("Stat", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.Stat("f5"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("OpenRead", func(b *testing.B) {
		buf := make([]byte, 64)
		b.ReportAllocs()
		for b.Loop() {
			f, err := r.Open("f5")
			if err != nil {
				b.Fatal(err)
			}
			_, _ = f.Read(buf)
			_ = f.Close()
		}
	})
	for _, name := range []string{"f5", "big"} {
		b.Run("ReadFile/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := r.ReadFile(name); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("ReadDir100", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.ReadDir("."); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkWrappers(b *testing.B) {
	m := benchFlat(10)
	ctx := context.Background()
	timed := WithTimeout(m, time.Minute)
	cases := []struct {
		name string
		fsys FS
		ctx  context.Context
	}{
		{"plain-nilctx", m, nil},
		{"plain-ctx", m, ctx},
		{"timeout-nilctx", timed, nil},
		{"timeout-ctx", timed, ctx},
	}
	for _, c := range cases {
		b.Run("Stat/"+c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.fsys.StatContext(c.ctx, "f5"); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Open+Read/"+c.name, func(b *testing.B) {
			buf := make([]byte, 16)
			b.ReportAllocs()
			for b.Loop() {
				f, err := c.fsys.OpenContext(c.ctx, "f5")
				if err != nil {
					b.Fatal(err)
				}
				_, _ = f.ReadContext(c.ctx, buf)
				_ = f.Close()
			}
		})
	}
}

func BenchmarkNewReader(b *testing.B) {
	data := make([]byte, 1<<20)
	m := NewMemory(map[string][]byte{"big": data})
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		f, _ := m.OpenContext(nil, "big") //nolint:staticcheck // nil ctx is valid here
		if _, err := io.Copy(io.Discard, NewReader(context.Background(), f)); err != nil {
			b.Fatal(err)
		}
		_ = f.Close()
	}
}

func BenchmarkIdentity(b *testing.B) {
	m := NewMemoryFromFiles(map[string]*MemoryFile{"f": {Data: []byte("x"), ModTime: time.Unix(1700000000, 12345)}})
	fi, _ := m.Stat("f")
	b.Run("Version", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = Version(fi)
		}
	})
	b.Run("FileID", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = FileID(fi)
		}
	})
	b.Run("StatTyped", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := StatTyped(m, "f"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkOpenRegistry(b *testing.B) {
	RegisterMemory("benchreg", benchFlat(1))
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Open(ctx, "memory://benchreg"); err != nil {
			b.Fatal(err)
		}
	}
}
