package smb

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/internal/netsim"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// benchFS dials a fake server holding a 5 MiB file and an album of 200
// small files, with the URL query given.
func benchFS(b *testing.B, query string) *FS {
	b.Helper()
	tree := fstest.MapFS{"big.flac": {Data: randomData(5 << 20)}}
	for i := range 200 {
		tree[fmt.Sprintf("album/%03d.flac", i)] = &fstest.MapFile{Data: randomData(1000)}
	}
	srv, err := smbtest.NewServer(smbtest.Options{Credits: 64, Shares: map[string]fs.FS{"share": tree}})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = srv.Close() })
	f, err := Dial(b.Context(), "smb://"+srv.Addr()+"/share"+query, WithAllowUnsigned())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = f.Close() })
	return f
}

func BenchmarkReadAt(b *testing.B) {
	for _, q := range []string{"?rsize=65536", "?rsize=1048576", "?rsize=1048576&maxinflight=1"} {
		b.Run(q[1:], func(b *testing.B) {
			f := benchFS(b, q)
			file, err := f.Open("big.flac")
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			p := make([]byte, 5<<20)
			b.SetBytes(int64(len(p)))
			for b.Loop() {
				if _, err := file.(*File).ReadAt(p, 0); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSequentialRead(b *testing.B) {
	for _, q := range []string{"?readahead=-1", "?readahead=1048576"} {
		b.Run(q[1:], func(b *testing.B) {
			f := benchFS(b, q)
			buf := make([]byte, 16<<10)
			b.SetBytes(5 << 20)
			for b.Loop() {
				file, err := f.Open("big.flac")
				if err != nil {
					b.Fatal(err)
				}
				for {
					_, err := file.Read(buf)
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				_ = file.Close()
			}
		})
	}
}

// BenchmarkTagReads reads a 64 KiB head and a 128-byte tail of each file
// in an album, as a tag scanner does.
func BenchmarkTagReads(b *testing.B) {
	f := benchFS(b, "")
	ents, err := f.ReadDir("album")
	if err != nil {
		b.Fatal(err)
	}
	head := make([]byte, 64<<10)
	tail := make([]byte, 128)
	for b.Loop() {
		for _, e := range ents {
			file, err := f.Open("album/" + e.Name())
			if err != nil {
				b.Fatal(err)
			}
			r := file.(*File)
			if _, err := r.ReadAt(head, 0); err != nil && !errors.Is(err, io.EOF) {
				b.Fatal(err)
			}
			if _, err := r.ReadAt(tail, 1000-128); err != nil && !errors.Is(err, io.EOF) {
				b.Fatal(err)
			}
			_ = r.Close()
		}
	}
}

// streamFS serves an 8 MiB file and dials it through a netsim proxy with
// the given profile.
func streamFS(b *testing.B, p netsim.Profile) (*FS, *netsim.Proxy) {
	b.Helper()
	tree := fstest.MapFS{"song.flac": {Data: randomData(8 << 20)}}
	srv, err := smbtest.NewServer(smbtest.Options{Credits: 64, Shares: map[string]fs.FS{"share": tree}})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = srv.Close() })
	px, err := netsim.New(srv.Addr(), p, 1)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = px.Close() })
	f, err := Dial(b.Context(), "smb://"+px.Addr()+"/share", WithAllowUnsigned())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = f.Close() })
	return f, px
}

// BenchmarkStreamLink plays an 8 MiB file in 16 KiB reads over each
// simulated link and reports the p99 and maximum read latency.
func BenchmarkStreamLink(b *testing.B) {
	for _, p := range netsim.Profiles {
		b.Run(p.Name, func(b *testing.B) {
			f, _ := streamFS(b, p)
			var stats netsim.Stats
			b.SetBytes(8 << 20)
			for b.Loop() {
				file, err := f.Open("song.flac")
				if err != nil {
					b.Fatal(err)
				}
				err = stats.Drain(file, 16<<10)
				_ = file.Close()
				if err != nil {
					b.Fatal(err)
				}
			}
			stats.Report(b)
		})
	}
}

// BenchmarkStreamCut drops the connection mid-file and times the read that
// follows, which reconnects.
func BenchmarkStreamCut(b *testing.B) {
	for _, p := range netsim.Profiles[:2] {
		b.Run(p.Name, func(b *testing.B) { streamCut(b, p) })
	}
}

// streamCut runs BenchmarkStreamCut over the link p.
func streamCut(b *testing.B, p netsim.Profile) {
	f, px := streamFS(b, p)
	buf := make([]byte, 16<<10)
	var stall time.Duration
	for b.Loop() {
		file, err := f.Open("song.flac")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(file, make([]byte, 1<<20)); err != nil {
			b.Fatal(err)
		}
		px.Cut()
		start := time.Now()
		if _, err := file.Read(buf); err != nil {
			b.Fatal(err)
		}
		stall += time.Since(start)
		_ = file.Close()
	}
	b.ReportMetric(float64(stall)/float64(time.Millisecond)/float64(b.N), "reconnect-ms")
}
