package smb

import (
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"testing"
	"testing/fstest"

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
	srv, err := smbtest.NewServer(smbtest.Options{Credits: 64, Shares: map[string]gofs.FS{"share": tree}})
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
