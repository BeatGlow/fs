// Package memnet is an in-memory network for tests.
//
// Tests that run a client and a server inside a [testing/synctest] bubble
// cannot use real sockets: a goroutine blocked on a socket never counts as
// durably blocked, so the bubble's fake clock stands still. Connections and
// listeners from this package wait on channels only, so the clock advances
// while a transfer, a dial or an Accept is waiting.
//
// A [Network] routes dials by port to the listeners made by [Network.Listen],
// refuses unknown ports and swallows dials to other hosts. A standalone
// [Listener] from [NewListener] has no routing and takes every dial. [Pipe]
// returns two connected ends without a listener.
//
// A connection holds up to 64 KiB of unread data per direction, as a socket
// buffer does; a write beyond that waits for the reader. Read and write
// deadlines work as on a TCP connection.
//
// The package is for test code only.
package memnet

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"
)

const (
	// Addr is the address a standalone [Listener] reports. The host does not
	// resolve; the dialer ignores it.
	Addr = "mem.test:80"

	// bufferSize is how much a connection holds unread before a write blocks.
	bufferSize = 64 << 10

	// backlog is how many dialed connections wait for Accept before a dial
	// blocks.
	backlog = 64

	// firstPort is one below the first port a [Network] hands out.
	firstPort = 20000
)

// addr is the address of a standalone listener or a pipe end.
type addr struct{ network, str string }

func (a addr) Network() string { return a.network }
func (a addr) String() string  { return a.str }

var (
	_ net.Addr = addr{}

	listenerAddr = addr{network: "mem", str: Addr}
	pipeAddr     = addr{network: "pipe", str: "127.0.0.1:22"}

	loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
)

var errRefused = errors.New("connection refused")

// A Network routes dials to listeners by port. Every address is 127.0.0.1.
// The zero value is ready to use and safe for concurrent use.
type Network struct {
	mu   sync.Mutex
	next int
	ls   map[int]*Listener
}

// Listen opens a listener on a free port, starting at 20001. Its address is a
// [*net.TCPAddr] on 127.0.0.1.
func (n *Network) Listen() *Listener {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ls == nil {
		n.ls = map[int]*Listener{}
		n.next = firstPort
	}
	n.next++
	server := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: n.next}
	l := newListener(server, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000 + n.next%10000})
	l.net = n
	n.ls[n.next] = l
	return l
}

// DialContext connects to a listener of n. The network argument is ignored.
// A port nobody listens on, or a closed listener, is refused with a
// [*net.OpError]. Any host but 127.0.0.1 is a black hole: the dial waits for
// ctx to end, as a dial to an unroutable address does, and fails with
// [os.ErrDeadlineExceeded] if ctx has a deadline and with ctx.Err otherwise.
func (n *Network) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: err}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ap.Addr().Unmap() != loopback {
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
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errRefused}
	}
	c, err := l.connect(ctx)
	if errors.Is(err, net.ErrClosed) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errRefused}
	}
	return c, err
}

// A Listener accepts the connections dialed to it. It implements
// [net.Listener]. Make one with [Network.Listen] or [NewListener].
type Listener struct {
	net     *Network // nil for a standalone listener
	server  net.Addr
	client  net.Addr
	backlog chan *conn
	done    chan struct{}
	dl      *deadline
	once    sync.Once
}

// NewListener returns a standalone listener, not part of any [Network]. Its
// address has network "mem" and string [Addr]. [Listener.DialContext] reaches
// it whatever address it is given.
func NewListener() *Listener {
	return newListener(listenerAddr, listenerAddr)
}

func newListener(server, client net.Addr) *Listener {
	return &Listener{
		server:  server,
		client:  client,
		backlog: make(chan *conn, backlog),
		done:    make(chan struct{}),
		dl:      newDeadline(),
	}
}

// Accept waits for the next dial. It returns [net.ErrClosed] after Close and
// [os.ErrDeadlineExceeded] once the deadline from SetDeadline has passed.
func (l *Listener) Accept() (net.Conn, error) {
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

// Close stops the listener. Accept and pending and later dials fail with
// [net.ErrClosed] (a [Network] dial reports a refused connection instead).
// Connections dialed but not yet accepted are closed. Close is idempotent and
// always returns nil.
func (l *Listener) Close() error {
	l.once.Do(func() {
		close(l.done)
		if l.net != nil {
			l.net.mu.Lock()
			delete(l.net.ls, l.server.(*net.TCPAddr).Port)
			l.net.mu.Unlock()
		}
		for {
			select {
			case c := <-l.backlog:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

// Addr returns the address of the listener.
func (l *Listener) Addr() net.Addr { return l.server }

// SetDeadline limits Accept, as [net.TCPListener.SetDeadline] does. The zero
// time removes the limit.
func (l *Listener) SetDeadline(t time.Time) error {
	l.dl.set(t)
	return nil
}

// DialContext connects to l whatever network and address it is given. It
// matches [net.Dialer.DialContext]. It returns [net.ErrClosed] if l is
// closed, and ctx.Err if ctx ends first.
func (l *Listener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return l.connect(ctx)
}

// Transport returns an [http.Transport] that dials l. It has no proxy and no
// HTTP/2.
func (l *Listener) Transport() *http.Transport {
	return &http.Transport{DialContext: l.DialContext}
}

// connect queues the server end of a new connection and returns the client
// end.
func (l *Listener) connect(ctx context.Context) (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	client, server := newPair(l.client, l.server)
	select {
	case l.backlog <- server:
		return client, nil
	case <-l.done:
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = client.Close()
		_ = server.Close()
		return nil, ctx.Err()
	}
}

// Pipe returns two connected connections, for a server that serves one
// connection it is handed. Unlike [net.Pipe] they buffer up to 64 KiB each
// way, so two peers that both write first (the two SSH version lines) do not
// wait for each other. Deadlines work as on a listener's connections.
func Pipe() (net.Conn, net.Conn) {
	return newPair(pipeAddr, pipeAddr)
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

// half is one direction of a connection: a bounded byte queue.
type half struct {
	mu      sync.Mutex
	buf     []byte
	wclosed bool          // the writer closed: the reader sees EOF after the data
	rclosed bool          // the reader closed: the writer gets an error
	ch      chan struct{} // closed and replaced on every change
}

func newHalf() *half { return &half{ch: make(chan struct{})} }

// changed wakes every waiter. The caller holds h.mu.
func (h *half) changed() {
	close(h.ch)
	h.ch = make(chan struct{})
}

// conn is one end of a connection.
type conn struct {
	r, w   *half
	rd, wd *deadline
	done   chan struct{}
	once   sync.Once
	local  net.Addr
	remote net.Addr
}

func newPair(clientAddr, serverAddr net.Addr) (client, server *conn) {
	ab, ba := newHalf(), newHalf()
	client = &conn{r: ba, w: ab, rd: newDeadline(), wd: newDeadline(), done: make(chan struct{}), local: clientAddr, remote: serverAddr}
	server = &conn{r: ab, w: ba, rd: newDeadline(), wd: newDeadline(), done: make(chan struct{}), local: serverAddr, remote: clientAddr}
	return client, server
}

// Read returns buffered data, then [io.EOF] once the peer has closed. After a
// local Close it returns [net.ErrClosed].
func (c *conn) Read(p []byte) (int, error) {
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

// Write blocks while the peer's buffer is full. It returns [net.ErrClosed]
// after a local Close and [io.ErrClosedPipe] once the peer has closed.
func (c *conn) Write(p []byte) (int, error) {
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
		if space := bufferSize - len(h.buf); space > 0 {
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

// Close closes this end. The peer reads what was written, then [io.EOF].
func (c *conn) Close() error {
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

func (c *conn) LocalAddr() net.Addr  { return c.local }
func (c *conn) RemoteAddr() net.Addr { return c.remote }

func (c *conn) SetDeadline(t time.Time) error {
	c.rd.set(t)
	c.wd.set(t)
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.rd.set(t)
	return nil
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.wd.set(t)
	return nil
}
