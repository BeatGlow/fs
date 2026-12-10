package sftp

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/beatglow/fs/sftp/internal/sftptest"
	"github.com/beatglow/fs/sftp/internal/wire"
)

// pipeDialer connects every dial to srv through an in-memory pipe, so the
// whole SSH session lives inside a synctest bubble and time is fake. srv
// itself must be created outside the bubble: its TCP listener is not.
func pipeDialer(srv *sftptest.Server) Option {
	return WithDialer(func(context.Context, string, string) (net.Conn, error) {
		c, s := bufPipe()
		go srv.ServeConn(s)
		return c, nil
	})
}

// half is one direction of a bufPipe: an unbounded byte queue. net.Pipe has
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

// bufPipe returns two connected in-memory conns. Deadlines are ignored: the
// session's context closes the conn instead.
func bufPipe() (net.Conn, net.Conn) {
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

func TestSynctestCallTimeoutAndDial(t *testing.T) {
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f, err := Dial(context.Background(), urlFor(srv, "/"), WithInsecureHostKey(), WithAgent(AgentOff), pipeDialer(srv),
			WithTimeouts(0, 10*time.Second, 0, -1))
		if err != nil {
			t.Fatal(err)
		}
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", Hang: true, Times: 2})
		for range 2 {
			begin := time.Now()
			_, err := f.Stat("hello.txt")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want deadline exceeded", err)
			}
			if d := time.Since(begin); d != 10*time.Second {
				t.Fatalf("timeout after %v, want exactly 10s of fake time", d)
			}
		}
		// The connection was replaced after the second timeout.
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		if got := srv.Stats().Conns; got != 2 {
			t.Fatalf("Conns = %d, want 2", got)
		}
		_ = f.Close()
	})
}

func TestSynctestNoLeaksAfterClose(t *testing.T) {
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f, err := Dial(context.Background(), urlFor(srv, "/"), WithInsecureHostKey(), WithAgent(AgentOff), pipeDialer(srv),
			WithTimeouts(0, 0, 0, time.Second)) // keepalive every second of fake time
		if err != nil {
			t.Fatal(err)
		}
		file, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 300_000)
		if _, err := file.(interface {
			ReadAt([]byte, int64) (int, error)
		}).ReadAt(buf, 0); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second) // several keepalives
		if _, err := f.ReadDir("many"); err != nil {
			t.Fatal(err)
		}
		_ = file.Close()
		_ = f.Close()
		// The bubble ends only when every goroutine of the client, the ssh
		// library and the fake server has exited, so a leak fails the test
		// as a deadlock.
	})
}

func TestSynctestReconnectBackoff(t *testing.T) {
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		refuse := true
		dialer := WithDialer(func(_ context.Context, _, _ string) (net.Conn, error) {
			if refuse {
				return nil, errors.New("connection refused")
			}
			c, s := bufPipe()
			go srv.ServeConn(s)
			return c, nil
		})
		refuse = false
		f, err := Dial(context.Background(), urlFor(srv, "/"), WithInsecureHostKey(), WithAgent(AgentOff), dialer,
			WithTimeouts(0, 0, 30*time.Second, -1))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		refuse = true
		srv.DropConnections()
		synctest.Wait()
		begin := time.Now()
		_, err = f.Stat("hello.txt")
		if err == nil {
			t.Fatal("Stat succeeded with the server unreachable")
		}
		if d := time.Since(begin); d > 30*time.Second {
			t.Fatalf("gave up after %v, RetryTimeout is 30s", d)
		}
		refuse = false
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatalf("after the server came back: %v", err)
		}
		_ = f.Close()
	})
}
