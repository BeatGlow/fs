package webdav

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/fstest"

	pfs "github.com/BeatGlow/fs"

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

func benchFS(b *testing.B, so *davtest.Options, opts ...pfs.OpenOption) (*FS, *davtest.Server) {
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
