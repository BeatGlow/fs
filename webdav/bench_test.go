package webdav

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"

	"github.com/BeatGlow/fs/internal/netsim"
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

// benchTree holds a 1500-entry directory, a 1000-entry directory for the
// sync benchmark and a 4 MiB file. Files in the listings are small so the
// fake server's own cost stays low; the benchmarks still run the server in
// process, so allocs/op include its share.
func benchTree() fstest.MapFS {
	tree := fstest.MapFS{
		"big.bin":   {Data: bytes.Repeat([]byte("0123456789abcdef"), 4<<20/16), ModTime: fakeMod},
		"a.txt":     {Data: []byte("0123456789"), ModTime: fakeMod},
		"deep/x.go": {Data: []byte("x"), ModTime: fakeMod},
	}
	for i := range 1500 {
		tree[fmt.Sprintf("many/file %04d.txt", i)] = &fstest.MapFile{Data: []byte("data"), ModTime: fakeMod}
	}
	for i := range 1000 {
		tree[fmt.Sprintf("sync/f%04d.txt", i)] = &fstest.MapFile{Data: []byte("data"), ModTime: fakeMod}
	}
	return tree
}

func benchFS(b *testing.B, so *davtest.Options, opts ...fs.OpenOption) (*FS, *davtest.Server) {
	b.Helper()
	if so == nil {
		so = &davtest.Options{}
	}
	so.Prefix = "/dav"
	srv := davtest.NewServer(b, benchTree(), so)
	f, err := Dial(context.Background(), srv.URL(), opts...)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = f.Close() })
	return f, srv
}

// BenchmarkDial opens a connection per iteration. Closing it normally would
// leave thousands of sockets in TIME_WAIT and exhaust the loopback ephemeral
// ports (and break every other benchmark on the machine), so the transport
// dials with linger 0: Close sends a RST and nothing waits. The transport is
// the caller's, so Dial's own transport setup is not part of the measurement.
func BenchmarkDial(b *testing.B) {
	srv := davtest.NewServer(b, benchTree(), &davtest.Options{Prefix: "/dav"})
	var d net.Dialer
	tr := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return c, err
	}}
	b.Cleanup(tr.CloseIdleConnections)
	b.ReportAllocs()
	for b.Loop() {
		f, err := Dial(context.Background(), srv.URL(), WithTransport(tr))
		if err != nil {
			b.Fatal(err)
		}
		_ = f.Close()
	}
}

func BenchmarkStat(b *testing.B) {
	f, _ := benchFS(b, nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.Stat("a.txt"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadDir1500(b *testing.B) {
	f, _ := benchFS(b, nil)
	b.ReportAllocs()
	for b.Loop() {
		ents, err := f.ReadDir("many")
		if err != nil || len(ents) != 1500 {
			b.Fatal(len(ents), err)
		}
	}
}

func BenchmarkReadDir1500OC(b *testing.B) {
	f, _ := benchFS(b, &davtest.Options{OC: true}, WithExtensions("oc"))
	b.ReportAllocs()
	for b.Loop() {
		ents, err := f.ReadDir("many")
		if err != nil || len(ents) != 1500 {
			b.Fatal(len(ents), err)
		}
	}
}

func BenchmarkReadAt1MiB(b *testing.B) {
	f, _ := benchFS(b, nil)
	file, err := f.Open("big.bin")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	p := make([]byte, 1<<20)
	b.ReportAllocs()
	b.SetBytes(int64(len(p)))
	for b.Loop() {
		if n, err := ra.ReadAt(p, 0); n != len(p) {
			b.Fatal(n, err)
		}
	}
}

func BenchmarkReadSequential(b *testing.B) {
	f, _ := benchFS(b, nil)
	buf := make([]byte, 32<<10)
	b.ReportAllocs()
	b.SetBytes(4 << 20)
	for b.Loop() {
		file, err := f.Open("big.bin")
		if err != nil {
			b.Fatal(err)
		}
		// Hide WriterTo/ReaderFrom so every 32 KiB read goes through Read.
		n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{file}, buf)
		_ = file.Close()
		if err != nil || n != 4<<20 {
			b.Fatal(n, err)
		}
	}
}

func BenchmarkChanges1000(b *testing.B) {
	f, _ := benchFS(b, nil)
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		cs, err := f.Changes(ctx, "sync", "")
		if err != nil || len(cs.Changed) != 1000 {
			b.Fatal(err)
		}
	}
}

// streamSize is the size of the file the streaming benchmarks read, about
// fifteen seconds of 24-bit/192 kHz FLAC.
const streamSize = 8 << 20

// streamFS serves an 8 MiB file and dials it through a netsim proxy of
// profile p with default options.
func streamFS(b *testing.B, p netsim.Profile) (*FS, *netsim.Proxy) {
	b.Helper()
	tree := fstest.MapFS{"track.flac": {Data: bytes.Repeat([]byte("0123456789abcdef"), streamSize/16), ModTime: fakeMod}}
	srv := davtest.NewServer(b, tree, &davtest.Options{Prefix: "/dav"})
	px, err := netsim.New(srv.Addr(), p, 1)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = px.Close() })
	u, err := url.Parse(srv.URL())
	if err != nil {
		b.Fatal(err)
	}
	u.Host = px.Addr()
	f, err := Dial(b.Context(), u.String())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = f.Close() })
	return f, px
}

// BenchmarkStreamLink reads a whole file in 16 KiB reads over each simulated
// link. p99-ms and max-ms are the slowest reads, which a player's buffer
// must ride out.
func BenchmarkStreamLink(b *testing.B) {
	for _, p := range netsim.Profiles {
		b.Run(p.Name, func(b *testing.B) {
			f, _ := streamFS(b, p)
			var stats netsim.Stats
			b.SetBytes(streamSize)
			for b.Loop() {
				file, err := f.Open("track.flac")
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

// BenchmarkStreamCut drops the connection after 1 MiB and times the reads
// until data flows again.
func BenchmarkStreamCut(b *testing.B) {
	for _, p := range netsim.Profiles[:2] {
		b.Run(p.Name, func(b *testing.B) { streamCut(b, p) })
	}
}

// streamCut runs BenchmarkStreamCut over the link p.
func streamCut(b *testing.B, link netsim.Profile) {
	f, px := streamFS(b, link)
	p := make([]byte, 16<<10)
	var total time.Duration
	for b.Loop() {
		file, err := f.Open("track.flac")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(file, make([]byte, 1<<20)); err != nil {
			b.Fatal(err)
		}
		px.Cut()
		start := time.Now()
		for tries := 0; ; tries++ {
			n, err := file.Read(p)
			if n > 0 {
				break
			}
			if err != nil && tries >= 5 {
				b.Fatal(err)
			}
		}
		total += time.Since(start)
		_ = file.Close()
	}
	b.ReportMetric(float64(total)/float64(time.Millisecond)/float64(b.N), "reconnect-ms")
}
