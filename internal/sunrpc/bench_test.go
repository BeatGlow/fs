package sunrpc

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/BeatGlow/fs/internal/xdr"
)

// echoServer answers every call on conn with a reply carrying the call's
// arguments as results, until conn closes.
func echoServer(conn net.Conn) {
	r := bufio.NewReaderSize(conn, 32<<10)
	for {
		rec, err := readRecord(r, 1<<24)
		if err != nil {
			return
		}
		c, err := parseCall(rec)
		if err != nil {
			return
		}
		e := xdr.NewEncoder(make([]byte, 0, 32+len(c.args)))
		e.Uint32(c.xid)
		e.Uint32(msgReply)
		e.Uint32(replyAccepted)
		e.Uint32(FlavorNone) // verifier
		e.Uint32(0)
		e.Uint32(acceptSuccess)
		reply := append(e.Bytes(), c.args...)
		if err := writeRecord(conn, reply, 1<<20); err != nil {
			return
		}
	}
}

func BenchmarkCall(b *testing.B) {
	for _, size := range []int{32, 1 << 20} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			cli, srvConn := net.Pipe()
			go echoServer(srvConn)
			c := NewClient(cli, Config{Prog: 100003, Vers: 4, Cred: AuthNone()})
			b.Cleanup(func() { _ = c.Close(); _ = srvConn.Close() })
			args := blob(make([]byte, size))
			var res blob
			ctx, cancel := context.WithCancel(b.Context()) // callers pass cancelable contexts
			defer cancel()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if err := c.Call(ctx, 1, &args, &res); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCallParallel(b *testing.B) {
	cli, srvConn := net.Pipe()
	go echoServer(srvConn)
	c := NewClient(cli, Config{Prog: 100003, Vers: 4, Cred: AuthNone()})
	b.Cleanup(func() { _ = c.Close(); _ = srvConn.Close() })
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		args := blob(make([]byte, 32))
		var res blob
		for pb.Next() {
			if err := c.Call(ctx, 1, &args, &res); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkReadRecord(b *testing.B) {
	for _, size := range []int{128, 1 << 20} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			var wire bytes.Buffer
			payload := make([]byte, size)
			if err := writeRecord(&bufferConn{buf: &wire}, payload, 1<<20); err != nil {
				b.Fatal(err)
			}
			src := bytes.NewReader(wire.Bytes())
			r := bufio.NewReaderSize(src, 32<<10)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				src.Reset(wire.Bytes())
				r.Reset(src)
				if _, err := readRecord(r, 1<<21); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkWriteRecord(b *testing.B) {
	for _, size := range []int{128, 1 << 20} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			payload := make([]byte, size)
			w := &bufferConn{buf: new(bytes.Buffer)}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				w.buf.Reset()
				if err := writeRecord(w, payload, 1<<20); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// bufferConn adapts a bytes.Buffer to net.Conn for writeRecord; only Write
// works.
type bufferConn struct {
	net.Conn
	buf *bytes.Buffer
}

func (c *bufferConn) Write(p []byte) (int, error) { return c.buf.Write(p) }
