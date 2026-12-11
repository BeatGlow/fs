package ftptest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

// memBuffer is how much a [MemNet] connection holds unread before a
// write blocks, as a socket buffer does.
const memBuffer = 64 << 10

// MemNet is an in-memory network for a server and its client, for tests
// that run inside a testing/synctest bubble. Goroutines blocked on its
// connections count as durably blocked, so the bubble's clock advances
// while a transfer waits; a real socket would hold it back.
//
// Set it as [Options].Net and give the client [MemNet.DialContext] as its
// dialer. Every address is 127.0.0.1 and the port picks the listener. The
// zero value is ready to use.
type MemNet struct {
	mu   sync.Mutex
	next int
	ls   map[int]*memListener
}

// DialContext connects to a listener of n. The network argument is
// ignored. A port nobody listens on is refused, and any address but
// 127.0.0.1 is a black hole: the dial waits for ctx to end, as a dial to an
// unroutable address does.
func (n *MemNet) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: err}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ap.Addr().Unmap() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		<-ctx.Done()
		if _, ok := ctx.Deadline(); ok {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
		}
		return nil, ctx.Err()
	}
	n.mu.Lock()
	l := n.ls[int(ap.Port())]
	n.mu.Unlock()
	if l == nil {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	client, server := newMemPair(l.addr)
	select {
	case l.backlog <- server:
		return client, nil
	case <-l.done:
	case <-ctx.Done():
		_ = client.Close()
		_ = server.Close()
		return nil, ctx.Err()
	}
	_ = client.Close()
	_ = server.Close()
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
}

// Listen opens a listener on a free port, for a scripted server in a test.
func (n *MemNet) Listen() net.Listener {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ls == nil {
		n.ls = map[int]*memListener{}
		n.next = 20000
	}
	n.next++
	l := &memListener{
		net:     n,
		addr:    &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: n.next},
		backlog: make(chan *memConn, 64),
		done:    make(chan struct{}),
		dl:      newDeadline(),
	}
	n.ls[n.next] = l
	return l
}

type memListener struct {
	net     *MemNet
	addr    *net.TCPAddr
	backlog chan *memConn
	done    chan struct{}
	dl      *deadline
	once    sync.Once
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.dl.wait():
		return nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case c := <-l.backlog:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.dl.wait():
		return nil, os.ErrDeadlineExceeded
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.net.mu.Lock()
		delete(l.net.ls, l.addr.Port)
		l.net.mu.Unlock()
	})
	return nil
}

func (l *memListener) Addr() net.Addr { return l.addr }

// SetDeadline limits Accept, as [net.TCPListener.SetDeadline] does.
func (l *memListener) SetDeadline(t time.Time) error {
	l.dl.set(t)
	return nil
}

// deadline is the deadline of a connection or listener, as in net.Pipe: a
// channel that is closed once the deadline has passed.
type deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func newDeadline() *deadline { return &deadline{cancel: make(chan struct{})} }

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // the timer func is closing it
	}
	d.timer = nil
	closed := isClosed(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		c := d.cancel
		d.timer = time.AfterFunc(dur, func() { close(c) })
		return
	}
	if !closed {
		close(d.cancel)
	}
}

func (d *deadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// memHalf is one direction of a connection: a bounded byte queue.
type memHalf struct {
	mu      sync.Mutex
	buf     []byte
	wclosed bool          // the writer closed: the reader sees EOF after the data
	rclosed bool          // the reader closed: the writer gets an error
	ch      chan struct{} // closed and replaced on every change
}

func newMemHalf() *memHalf { return &memHalf{ch: make(chan struct{})} }

// changed wakes every waiter. The caller holds h.mu.
func (h *memHalf) changed() {
	close(h.ch)
	h.ch = make(chan struct{})
}

type memConn struct {
	r, w   *memHalf
	rd, wd *deadline
	done   chan struct{}
	once   sync.Once
	local  net.Addr
	remote net.Addr
}

func newMemPair(server *net.TCPAddr) (client, srv *memConn) {
	ab, ba := newMemHalf(), newMemHalf()
	cliAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000 + server.Port%10000}
	client = &memConn{r: ba, w: ab, rd: newDeadline(), wd: newDeadline(), done: make(chan struct{}), local: cliAddr, remote: server}
	srv = &memConn{r: ab, w: ba, rd: newDeadline(), wd: newDeadline(), done: make(chan struct{}), local: server, remote: cliAddr}
	return client, srv
}

func (c *memConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	h := c.r
	for {
		select {
		case <-c.done:
			return 0, net.ErrClosed
		case <-c.rd.wait():
			return 0, os.ErrDeadlineExceeded
		default:
		}
		h.mu.Lock()
		if len(h.buf) > 0 {
			n := copy(p, h.buf)
			h.buf = h.buf[n:]
			h.changed()
			h.mu.Unlock()
			return n, nil
		}
		if h.wclosed {
			h.mu.Unlock()
			return 0, io.EOF
		}
		ch := h.ch
		h.mu.Unlock()
		select {
		case <-ch:
		case <-c.done:
		case <-c.rd.wait():
		}
	}
}

func (c *memConn) Write(p []byte) (int, error) {
	h := c.w
	total := 0
	for {
		select {
		case <-c.done:
			return total, net.ErrClosed
		case <-c.wd.wait():
			return total, os.ErrDeadlineExceeded
		default:
		}
		h.mu.Lock()
		if h.rclosed || h.wclosed {
			h.mu.Unlock()
			return total, io.ErrClosedPipe
		}
		if total == len(p) {
			h.mu.Unlock()
			return total, nil
		}
		if space := memBuffer - len(h.buf); space > 0 {
			n := min(space, len(p)-total)
			h.buf = append(h.buf, p[total:total+n]...)
			total += n
			h.changed()
			h.mu.Unlock()
			continue
		}
		ch := h.ch
		h.mu.Unlock()
		select {
		case <-ch:
		case <-c.done:
		case <-c.wd.wait():
		}
	}
}

func (c *memConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.r.mu.Lock()
		c.r.rclosed = true
		c.r.changed()
		c.r.mu.Unlock()
		c.w.mu.Lock()
		c.w.wclosed = true
		c.w.changed()
		c.w.mu.Unlock()
	})
	return nil
}

func (c *memConn) LocalAddr() net.Addr  { return c.local }
func (c *memConn) RemoteAddr() net.Addr { return c.remote }

func (c *memConn) SetDeadline(t time.Time) error {
	c.rd.set(t)
	c.wd.set(t)
	return nil
}

func (c *memConn) SetReadDeadline(t time.Time) error {
	c.rd.set(t)
	return nil
}

func (c *memConn) SetWriteDeadline(t time.Time) error {
	c.wd.set(t)
	return nil
}
