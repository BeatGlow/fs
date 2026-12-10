package nfs_test

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"testing"
	"testing/fstest"

	"github.com/beatglow/fs/nfs"
	"github.com/beatglow/fs/nfs/internal/nfstest"
)

// benchFS mounts an in-memory nfstest server exporting a 5 MiB file "big",
// a directory "many" of 1500 entries and a small file.
func benchFS(b *testing.B) *nfs.FS {
	b.Helper()
	big := make([]byte, 5<<20)
	for i := range big {
		big[i] = byte(i%251 + 1) // never zero, so the server sends data rather than a hole
	}
	root := fstest.MapFS{
		"hello.txt":        {Data: []byte("hello, world\n")},
		"dir/sub/deep.txt": {Data: []byte("deep\n")},
		"big":              {Data: big},
	}
	for i := range 1500 {
		root[fmt.Sprintf("many/file-%04d.txt", i)] = &fstest.MapFile{Data: []byte("x")}
	}
	srv := nfstest.NewServer(b, root, &nfstest.Options{Memory: true, MaxRead: 1 << 20, ReaddirMax: 1 << 20})
	dial := func(context.Context, string, string) (net.Conn, error) { return srv.Dial() }
	fsys, err := nfs.Dial(b.Context(), "nfs://memory:2049/export", nfs.WithDialer(dial))
	if err != nil {
		b.Fatalf("Dial: %v", err)
	}
	b.Cleanup(func() { _ = fsys.Close() })
	return fsys
}

func BenchmarkStat(b *testing.B) {
	fsys := benchFS(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := fs.Stat(fsys, "dir/sub/deep.txt"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadDir1500(b *testing.B) {
	fsys := benchFS(b)
	b.ReportAllocs()
	for b.Loop() {
		ents, err := fs.ReadDir(fsys, "many")
		if err != nil {
			b.Fatal(err)
		}
		if len(ents) != 1500 {
			b.Fatalf("got %d entries", len(ents))
		}
	}
}

func BenchmarkReadAt1MiB(b *testing.B) {
	fsys := benchFS(b)
	f, err := fsys.Open("big")
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // benchmark
	buf := make([]byte, 1<<20)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.(io.ReaderAt).ReadAt(buf, 1<<20); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadSequential5MiB(b *testing.B) {
	fsys := benchFS(b)
	buf := make([]byte, 128<<10)
	b.SetBytes(5 << 20)
	b.ReportAllocs()
	for b.Loop() {
		f, err := fsys.Open("big")
		if err != nil {
			b.Fatal(err)
		}
		n, err := io.CopyBuffer(io.Discard, struct{ io.Reader }{f}, buf)
		_ = f.Close()
		if err != nil || n != 5<<20 {
			b.Fatalf("copied %d, %v", n, err)
		}
	}
}

func BenchmarkOpenClose(b *testing.B) {
	fsys := benchFS(b)
	b.ReportAllocs()
	for b.Loop() {
		f, err := fsys.Open("hello.txt")
		if err != nil {
			b.Fatal(err)
		}
		if err := f.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStatParallel(b *testing.B) {
	fsys := benchFS(b)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := fs.Stat(fsys, "dir/sub/deep.txt"); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
