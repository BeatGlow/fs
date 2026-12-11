package nfs_test

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/internal/netsim"
	"github.com/BeatGlow/fs/nfs"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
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

// streamFS serves an 8 MiB file over TCP and dials it through a netsim
// proxy with the given profile.
func streamFS(b *testing.B, p netsim.Profile) (*nfs.FS, *netsim.Proxy) {
	b.Helper()
	data := make([]byte, 8<<20)
	for i := range data {
		data[i] = byte(i%251 + 1) // never zero, so the server sends data rather than a hole
	}
	root := fstest.MapFS{"song.flac": {Data: data}}
	srv := nfstest.NewServer(b, root, &nfstest.Options{MaxRead: 1 << 20, ReaddirMax: 1 << 20})
	px, err := netsim.New(srv.Addr(), p, 1)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = px.Close() })
	fsys, err := nfs.Dial(b.Context(), "nfs://"+px.Addr()+"/export")
	if err != nil {
		b.Fatalf("Dial: %v", err)
	}
	b.Cleanup(func() { _ = fsys.Close() })
	return fsys, px
}

// BenchmarkStreamLink plays an 8 MiB file in 16 KiB reads over each
// simulated link and reports the p99 and maximum read latency.
func BenchmarkStreamLink(b *testing.B) {
	for _, p := range netsim.Profiles {
		b.Run(p.Name, func(b *testing.B) {
			fsys, _ := streamFS(b, p)
			var stats netsim.Stats
			b.SetBytes(8 << 20)
			for b.Loop() {
				f, err := fsys.Open("song.flac")
				if err != nil {
					b.Fatal(err)
				}
				err = stats.Drain(f, 16<<10)
				_ = f.Close()
				if err != nil {
					b.Fatal(err)
				}
			}
			stats.Report(b)
		})
	}
}

// BenchmarkStreamCut drops the connection mid-file and times the read that
// follows, which repeats its call on a new connection.
func BenchmarkStreamCut(b *testing.B) {
	for _, p := range netsim.Profiles[:2] {
		b.Run(p.Name, func(b *testing.B) { streamCut(b, p) })
	}
}

// streamCut runs BenchmarkStreamCut over the link p.
func streamCut(b *testing.B, p netsim.Profile) {
	fsys, px := streamFS(b, p)
	buf := make([]byte, 16<<10)
	var stall time.Duration
	for b.Loop() {
		f, err := fsys.Open("song.flac")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(f, make([]byte, 1<<20)); err != nil {
			b.Fatal(err)
		}
		px.Cut()
		start := time.Now()
		if _, err := f.Read(buf); err != nil {
			b.Fatal(err)
		}
		stall += time.Since(start)
		_ = f.Close()
	}
	b.ReportMetric(float64(stall)/float64(time.Millisecond)/float64(b.N), "reconnect-ms")
}
