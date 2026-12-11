package sftp

import (
	"io"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/internal/netsim"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
)

// streamFS serves an 8 MiB file and dials it through a netsim proxy with
// the given profile.
func streamFS(b *testing.B, p netsim.Profile) (*FS, *netsim.Proxy) {
	b.Helper()
	root := fstest.MapFS{"song.flac": {Data: content(2, 8<<20), Mode: 0o644, ModTime: modTime}}
	srv := sftptest.NewServer(b, root, nil)
	px, err := netsim.New(srv.Addr(), p, 1)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = px.Close() })
	u := url.URL{Scheme: "sftp", User: url.UserPassword(sftptest.DefaultUser, sftptest.DefaultPassword), Host: px.Addr(), Path: "/"}
	f, err := Dial(b.Context(), u.String(), WithInsecureHostKey())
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
