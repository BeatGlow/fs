package ftp

import (
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

const (
	benchDirEntries = 5000
	benchFileSize   = 4 << 20
	benchWalkFiles  = 40 * 50
)

// benchTree holds a 5,000-entry directory, a multi-MiB file, a small file
// and a tree of a few thousand entries for WalkDir.
func benchTree() fstest.MapFS {
	m := fstest.MapFS{
		"big.bin":   {Data: content(7, benchFileSize), Mode: 0o644, ModTime: modTime},
		"small.txt": {Data: content(8, 20_000), Mode: 0o644, ModTime: modTime},
	}
	for i := range benchDirEntries {
		m[fmt.Sprintf("dir/f%05d.flac", i)] = &fstest.MapFile{Data: []byte{byte(i)}, Mode: 0o644, ModTime: modTime}
	}
	for d := range 40 {
		for i := range 50 {
			m[fmt.Sprintf("walk/a%02d/t%03d.mp3", d, i)] = &fstest.MapFile{Data: []byte{byte(i)}, Mode: 0o644, ModTime: modTime}
		}
	}
	return m
}

func benchServer(b *testing.B, o *ftptest.Options) *ftptest.Server {
	b.Helper()
	return start(b, benchTree(), o)
}

// listingModes are the two ways of listing: MLSD, and LIST with nomlsd.
var listingModes = []struct {
	name  string
	query string
}{
	{name: "MLSD"},
	{name: "LIST", query: "nomlsd=true"},
}

func BenchmarkReadDir(b *testing.B) {
	for _, tc := range listingModes {
		b.Run(tc.name, func(b *testing.B) {
			srv := benchServer(b, nil)
			f := dialURL(b, urlFor(srv, "ftp", "/", tc.query))
			b.ReportAllocs()
			for b.Loop() {
				ents, err := f.ReadDir("dir")
				if err != nil || len(ents) != benchDirEntries {
					b.Fatalf("ReadDir = %d entries, %v", len(ents), err)
				}
			}
		})
	}
}

// BenchmarkStat stats names in the 5,000-entry directory: with MLST, and
// without it, where the parent's listing answers.
func BenchmarkStat(b *testing.B) {
	for _, tc := range []struct {
		name  string
		query string
	}{
		{name: "MLST"},
		{name: "parent", query: "nomlsd=true"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			srv := benchServer(b, nil)
			f := dialURL(b, urlFor(srv, "ftp", "/", tc.query))
			names := make([]string, 256)
			r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test data
			for i := range names {
				names[i] = fmt.Sprintf("dir/f%05d.flac", r.IntN(benchDirEntries))
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				fi, err := f.Stat(names[i%len(names)])
				if err != nil || fi.Size() != 1 {
					b.Fatalf("Stat = %v, %v", fi, err)
				}
				i++
			}
		})
	}
}

func BenchmarkRead(b *testing.B) {
	for _, size := range []int{32 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("buf=%dKiB", size>>10), func(b *testing.B) {
			srv := benchServer(b, nil)
			f := dialTo(b, srv, "/")
			buf := make([]byte, size)
			b.SetBytes(benchFileSize)
			b.ReportAllocs()
			for b.Loop() {
				file, err := f.Open("big.bin")
				if err != nil {
					b.Fatal(err)
				}
				var total int
				for {
					n, err := file.Read(buf)
					total += n
					if err == io.EOF { //nolint:errorlint // io.EOF by contract
						break
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				_ = file.Close()
				if total != benchFileSize {
					b.Fatalf("read %d bytes, want %d", total, benchFileSize)
				}
			}
		})
	}
}

// BenchmarkReadAt runs the read patterns of a tag reader and a media
// player on one open file.
func BenchmarkReadAt(b *testing.B) {
	type span struct {
		off int64
		n   int
	}
	r := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // deterministic test data
	random := make([]span, 16)
	for i := range random {
		random[i] = span{off: r.Int64N(benchFileSize - 64<<10), n: 64 << 10}
	}
	var skips []span
	for off := int64(0); off+4096 <= benchFileSize; off += 64 << 10 {
		skips = append(skips, span{off: off, n: 4096})
	}
	for _, tc := range []struct {
		name  string
		spans []span
	}{
		// ID3v2 at the head, then ID3v1 and APE tags at the tail.
		{name: "headtail", spans: []span{{0, 10}, {10, 4096}, {benchFileSize - 128, 128}, {benchFileSize - 32<<10, 32 << 10}}},
		// Forward gaps under SkipThreshold, as a demuxer skipping frames.
		{name: "skip", spans: skips},
		{name: "random", spans: random},
	} {
		b.Run(tc.name, func(b *testing.B) {
			srv := benchServer(b, nil)
			f := dialTo(b, srv, "/")
			buf := make([]byte, 64<<10)
			var total int64
			for _, s := range tc.spans {
				total += int64(s.n)
			}
			b.SetBytes(total)
			b.ReportAllocs()
			for b.Loop() {
				file, err := f.Open("big.bin")
				if err != nil {
					b.Fatal(err)
				}
				ra := file.(io.ReaderAt) //nolint:forcetypeassert // *File is a ReaderAt
				for _, s := range tc.spans {
					if _, err := ra.ReadAt(buf[:s.n], s.off); err != nil {
						b.Fatal(err)
					}
				}
				_ = file.Close()
			}
		})
	}
}

func BenchmarkReadFileSmall(b *testing.B) {
	srv := benchServer(b, nil)
	f := dialTo(b, srv, "/")
	b.SetBytes(20_000)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.ReadFile("small.txt"); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSmallFileReads reads a small file through the small-file cache
// in 4 KiB pieces.
func BenchmarkSmallFileReads(b *testing.B) {
	srv := benchServer(b, nil)
	f := dialTo(b, srv, "/")
	buf := make([]byte, 4096)
	b.SetBytes(20_000)
	b.ReportAllocs()
	for b.Loop() {
		file, err := f.Open("small.txt")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.CopyBuffer(io.Discard, struct{ io.Reader }{file}, buf); err != nil {
			b.Fatal(err)
		}
		_ = file.Close()
	}
}

func BenchmarkWalkDir(b *testing.B) {
	for _, tc := range listingModes {
		b.Run(tc.name, func(b *testing.B) {
			srv := benchServer(b, nil)
			f := dialURL(b, urlFor(srv, "ftp", "/", tc.query))
			b.ReportAllocs()
			for b.Loop() {
				n := 0
				err := fs.WalkDir(f, "walk", func(_ string, d fs.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if !d.IsDir() {
						if _, err := d.Info(); err != nil {
							return err
						}
						n++
					}
					return nil
				})
				if err != nil || n != benchWalkFiles {
					b.Fatalf("WalkDir: %d files, %v", n, err)
				}
			}
		})
	}
}

// BenchmarkParallel runs readers and stats from many goroutines against a
// pool of four connections.
func BenchmarkParallel(b *testing.B) {
	b.Run("ReadAt", func(b *testing.B) {
		srv := benchServer(b, nil)
		f := dialTo(b, srv, "/", WithMaxConns(4))
		b.SetBytes(64 << 10)
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			file, err := f.Open("big.bin")
			if err != nil {
				b.Error(err)
				return
			}
			defer func() { _ = file.Close() }()
			ra := file.(io.ReaderAt) //nolint:forcetypeassert // *File is a ReaderAt
			buf := make([]byte, 64<<10)
			var off int64
			for pb.Next() {
				if off+int64(len(buf)) > benchFileSize {
					off = 0
				}
				if _, err := ra.ReadAt(buf, off); err != nil {
					b.Error(err)
					return
				}
				off += int64(len(buf))
			}
		})
	})
	b.Run("Stat", func(b *testing.B) {
		srv := benchServer(b, nil)
		f := dialTo(b, srv, "/", WithMaxConns(4))
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			i := 0
			for pb.Next() {
				if _, err := f.Stat(fmt.Sprintf("dir/f%05d.flac", i%benchDirEntries)); err != nil {
					b.Error(err)
					return
				}
				i += 7
			}
		})
	})
}
