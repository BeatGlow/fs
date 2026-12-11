package data

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

const benchSize = 32 << 20

func benchTree() fstest.MapFS {
	return fstest.MapFS{
		"track.flac": {Data: bytes.Repeat([]byte("0123456789abcdef"), benchSize/16), ModTime: time.Unix(1_700_000_000, 0)},
		"small.txt":  {Data: []byte("hello\n"), ModTime: time.Unix(1_700_000_000, 0)},
	}
}

var benchModes = []struct {
	name string
	srv  ftptest.Options
	mode ctrl.TLSMode
}{
	{name: "plain"},
	{name: "tls", srv: ftptest.Options{TLS: ftptest.TLSExplicit}, mode: ctrl.TLSExplicit},
}

// resetDial connects like the default dialer but closes with a reset, so
// a benchmark that opens thousands of data connections does not run out of
// ephemeral ports in TIME_WAIT.
func resetDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	return c, nil
}

// BenchmarkTransferRead retrieves a 32 MiB file with the caller's buffer
// of each size.
func BenchmarkTransferRead(b *testing.B) {
	for _, m := range benchModes {
		srv := ftptest.NewServer(b, benchTree(), &m.srv)
		for _, size := range []int{32 << 10, 64 << 10, 1 << 20} {
			b.Run(m.name+"/buf="+strconv.Itoa(size>>10)+"K", func(b *testing.B) {
				c := login(b, srv, m.mode)
				ctx := b.Context()
				cfg := &Config{Timeout: 5 * time.Second, Dialer: resetDial}
				var st State
				p := make([]byte, size)
				b.SetBytes(benchSize)
				b.ReportAllocs()
				for b.Loop() {
					t, err := Open(ctx, c, cfg, &st, Request{Cmd: "RETR", Arg: "/track.flac"})
					if err != nil {
						b.Fatal(err)
					}
					for {
						_, err := t.Read(ctx, p)
						if errors.Is(err, io.EOF) {
							break
						}
						if err != nil {
							b.Fatal(err)
						}
					}
					if t.N() != benchSize || !t.Close() {
						b.Fatalf("read %d bytes, want %d", t.N(), benchSize)
					}
				}
			})
		}
	}
}

// BenchmarkOpen measures setting up one transfer of a tiny file: EPSV,
// connect, RETR, TLS when on, and the final reply.
func BenchmarkOpen(b *testing.B) {
	for _, m := range benchModes {
		b.Run(m.name, func(b *testing.B) {
			srv := ftptest.NewServer(b, benchTree(), &m.srv)
			c := login(b, srv, m.mode)
			ctx := b.Context()
			cfg := &Config{Timeout: 5 * time.Second, Dialer: resetDial}
			var st State
			p := make([]byte, 512)
			b.ReportAllocs()
			for b.Loop() {
				t, err := Open(ctx, c, cfg, &st, Request{Cmd: "RETR", Arg: "/small.txt"})
				if err != nil {
					b.Fatal(err)
				}
				for {
					_, err := t.Read(ctx, p)
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				if !t.Close() {
					b.Fatal("Close: connection not reusable")
				}
			}
		})
	}
}
