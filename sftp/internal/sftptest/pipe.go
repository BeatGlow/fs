package sftptest

import (
	"io"
	"net"
	"sync"
	"time"
)

// half is one direction of a Pipe: an unbounded byte queue. net.Pipe has
// no buffer, so two SSH peers that both write their version line first would
// wait for each other forever.
type half struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool // the writer closed
	gone   bool // the reader closed
}

func newHalf() *half { h := &half{}; h.cond = sync.NewCond(&h.mu); return h }

type pipeEnd struct {
	r, w *half
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "127.0.0.1:22" }

// Pipe returns two connected in-memory conns for [Server.ServeConn], so a test
// can run a whole SSH session inside a testing/synctest bubble, where time is
// fake and advances only when every goroutine is blocked. Unlike [net.Pipe] it
// buffers writes: two SSH peers that both write their version line first would
// otherwise wait for each other forever. Deadlines are ignored: closing the
// conn is what ends a blocked Read.
func Pipe() (net.Conn, net.Conn) {
	a, b := newHalf(), newHalf()
	return &pipeEnd{r: a, w: b}, &pipeEnd{r: b, w: a}
}

func (e *pipeEnd) Read(p []byte) (int, error) {
	h := e.r
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.buf) == 0 && !h.closed && !h.gone {
		h.cond.Wait()
	}
	if h.gone {
		return 0, io.ErrClosedPipe
	}
	if len(h.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, h.buf)
	h.buf = h.buf[n:]
	return n, nil
}

func (e *pipeEnd) Write(p []byte) (int, error) {
	h := e.w
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.gone {
		return 0, io.ErrClosedPipe
	}
	h.buf = append(h.buf, p...)
	h.cond.Broadcast()
	return len(p), nil
}

func (e *pipeEnd) Close() error {
	e.w.mu.Lock()
	e.w.closed = true
	e.w.cond.Broadcast()
	e.w.mu.Unlock()
	e.r.mu.Lock()
	e.r.gone = true
	e.r.cond.Broadcast()
	e.r.mu.Unlock()
	return nil
}

func (*pipeEnd) LocalAddr() net.Addr              { return pipeAddr{} }
func (*pipeEnd) RemoteAddr() net.Addr             { return pipeAddr{} }
func (*pipeEnd) SetDeadline(time.Time) error      { return nil }
func (*pipeEnd) SetReadDeadline(time.Time) error  { return nil }
func (*pipeEnd) SetWriteDeadline(time.Time) error { return nil }
