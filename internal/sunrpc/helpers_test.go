package sunrpc

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"

	"github.com/beatglow/fs/internal/xdr"
)

// blob is an opaque<> value used as both arguments and results.
type blob []byte

func (b blob) MarshalXDR(e *xdr.Encoder) error { return e.Opaque(b, 0) }

func (b *blob) UnmarshalXDR(d *xdr.Decoder) error {
	v, err := d.Opaque(0)
	*b = v
	return err
}

// failMarshal and failUnmarshal exercise codec failures.
type failMarshal struct{}

func (failMarshal) MarshalXDR(*xdr.Encoder) error { return fmt.Errorf("boom") }

type failUnmarshal struct{}

func (*failUnmarshal) UnmarshalXDR(*xdr.Decoder) error { return fmt.Errorf("boom") }

// call is a CALL message as seen by the test server.
type call struct {
	xid, prog, vers, proc uint32
	credFlavor            uint32
	credBody              []byte
	args                  []byte
}

func parseCall(rec []byte) (call, error) {
	d := xdr.NewDecoder(rec, xdr.Limits{})
	var c call
	var mtype, rpcvers, verfFlavor uint32
	for _, p := range []*uint32{&c.xid, &mtype, &rpcvers, &c.prog, &c.vers, &c.proc, &c.credFlavor} {
		v, err := d.Uint32()
		if err != nil {
			return c, err
		}
		*p = v
	}
	var err error
	if c.credBody, err = d.Opaque(400); err != nil {
		return c, err
	}
	if verfFlavor, err = d.Uint32(); err != nil {
		return c, err
	}
	if _, err = d.Opaque(400); err != nil {
		return c, err
	}
	if mtype != 0 || rpcvers != 2 || verfFlavor != 0 {
		return c, fmt.Errorf("bad call header: mtype %d rpcvers %d verf %d", mtype, rpcvers, verfFlavor)
	}
	c.args = rec[d.Offset():]
	return c, nil
}

// srv is the server end of a test connection.
type srv struct {
	conn net.Conn
	r    *bufio.Reader
	wmu  sync.Mutex
}

func (s *srv) readCall() (call, error) {
	rec, err := readRecord(s.r, 1<<24)
	if err != nil {
		return call{}, err
	}
	return parseCall(rec)
}

// writeFragments writes payload as fragments of the given sizes; the last
// fragment takes the remainder.
func (s *srv) writeFragments(payload []byte, sizes ...int) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for _, n := range sizes {
		if err := s.writeFrag(payload[:n], false); err != nil {
			return err
		}
		payload = payload[n:]
	}
	return s.writeFrag(payload, true)
}

func (s *srv) writeFrag(p []byte, last bool) error {
	h := uint32(len(p)) //nolint:gosec // test fragments are tiny
	if last {
		h |= lastFragment
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], h)
	_, err := s.conn.Write(append(hdr[:], p...))
	return err
}

func (s *srv) send(payload []byte) error { return s.writeFragments(payload) }

// replyMsg builds an rpc_msg REPLY from raw XDR words.
func replyMsg(xid uint32, words ...uint32) []byte {
	e := xdr.NewEncoder(nil)
	e.Uint32(xid)
	e.Uint32(1)
	for _, w := range words {
		e.Uint32(w)
	}
	return e.Bytes()
}

// okReply builds MSG_ACCEPTED/SUCCESS followed by results.
func okReply(xid uint32, results []byte) []byte {
	return append(replyMsg(xid, 0, 0, 0, 0), results...)
}

func acceptReply(xid, stat uint32, extra ...uint32) []byte {
	return replyMsg(xid, append([]uint32{0, 0, 0, stat}, extra...)...)
}

func deniedReply(xid, stat uint32, extra ...uint32) []byte {
	return replyMsg(xid, append([]uint32{1, stat}, extra...)...)
}

func opaqueBytes(b []byte) []byte {
	e := xdr.NewEncoder(nil)
	_ = e.Opaque(b, 0)
	return e.Bytes()
}

// echo answers calls until the connection ends, returning the args as results.
func (s *srv) echo() {
	for {
		c, err := s.readCall()
		if err != nil {
			return
		}
		if s.send(okReply(c.xid, c.args)) != nil {
			return
		}
	}
}

type transport struct {
	name string
	dial func(t testing.TB) (net.Conn, *srv)
}

var transports = []transport{
	{"pipe", func(t testing.TB) (net.Conn, *srv) {
		c, s := net.Pipe()
		t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
		return c, &srv{conn: s, r: bufio.NewReader(s)}
	}},
	{"tcp", func(t testing.TB) (net.Conn, *srv) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		type acc struct {
			c   net.Conn
			err error
		}
		ch := make(chan acc, 1)
		go func() {
			c, err := l.Accept()
			ch <- acc{c, err}
		}()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		a := <-ch
		if a.err != nil {
			t.Fatal(a.err)
		}
		t.Cleanup(func() { _ = c.Close(); _ = a.c.Close() })
		return c, &srv{conn: a.c, r: bufio.NewReader(a.c)}
	}},
}

// forTransports runs f as a parallel subtest on each transport.
func forTransports(t *testing.T, f func(t *testing.T, conn net.Conn, s *srv)) {
	t.Helper()
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			t.Parallel()
			conn, s := tr.dial(t)
			f(t, conn, s)
		})
	}
}

// newTestClient returns a client that is closed when the test ends.
func newTestClient(t testing.TB, conn net.Conn, cfg Config) *Client {
	t.Helper()
	if cfg.Prog == 0 {
		cfg.Prog = 100003
		cfg.Vers = 4
	}
	c := NewClient(conn, cfg)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// logBuf is a goroutine-safe log sink.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func debugLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func bufioReader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }
