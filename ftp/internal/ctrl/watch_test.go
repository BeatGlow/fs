package ctrl

import (
	"bufio"
	"context"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// gateConn is a net.Conn that answers "200 ok" to each command and lets a
// test hold back a SetDeadline into the past, as a context.AfterFunc
// goroutine that the scheduler has started but not yet run would.
type gateConn struct {
	net.Conn // unused methods panic on nil, which the test never reaches

	mu       sync.Mutex
	deadline time.Time
	replies  int           // replies still to serve
	afterOne func()        // called after the first reply is served
	gate     chan struct{} // a past deadline waits for it to close
	entered  chan struct{} // closed when a past deadline starts waiting
	applied  chan struct{} // closed when a past deadline has been stored
	once     sync.Once
	served   int
}

func (g *gateConn) Read(p []byte) (int, error) {
	g.mu.Lock()
	second := g.served >= 1
	g.mu.Unlock()
	if second {
		// The second exchange has set its deadline: let a held kill finish
		// now, so that it lands after it.
		g.once.Do(func() { close(g.gate) })
		select {
		case <-g.applied:
		case <-time.After(time.Second):
		}
	}
	g.mu.Lock()
	if !g.deadline.IsZero() && time.Now().After(g.deadline) {
		g.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	if g.replies == 0 {
		g.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	g.replies--
	g.served++
	first := g.served == 1
	g.mu.Unlock()
	n := copy(p, "200 ok\r\n")
	if first && g.afterOne != nil {
		g.afterOne()
	}
	return n, nil
}

func (g *gateConn) Write(p []byte) (int, error) { return len(p), nil }

func (g *gateConn) SetDeadline(t time.Time) error {
	if t.Before(time.Now()) {
		close2(g.entered)
		<-g.gate
		g.mu.Lock()
		g.deadline = t
		g.mu.Unlock()
		close2(g.applied)
		return nil
	}
	g.mu.Lock()
	g.deadline = t
	g.mu.Unlock()
	return nil
}

func close2(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func (g *gateConn) Close() error { return nil }

func TestCmdLateWatcherDoesNotFailNextCommand(t *testing.T) {
	t.Parallel()
	// In a synctest bubble the 50ms wait below is on a fake clock: the fixed Cmd
	// is durably blocked on the gate, so the wait ends when time reaches 50ms,
	// and an unfixed Cmd has already returned by then.
	synctest.Test(t, func(t *testing.T) {
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		g := &gateConn{
			replies: 2,
			gate:    make(chan struct{}),
			entered: make(chan struct{}),
			applied: make(chan struct{}),
		}
		// The context ends just as the first reply has been delivered.
		g.afterOne = cancel1
		c := &Conn{
			cfg: Config{CallTimeout: 5 * time.Second, MaxLines: 16},
			raw: g,
			nc:  g,
			br:  bufio.NewReader(g),
		}

		done := make(chan error, 1)
		go func() {
			_, err := c.Cmd(ctx1, "NOOP")
			done <- err
		}()
		select {
		case <-g.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the watcher never ran")
		}
		// A fixed Cmd waits for the held watcher; an unfixed one returns.
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("first Cmd: %v", err)
			}
		case <-time.After(50 * time.Millisecond):
			g.once.Do(func() { close(g.gate) })
			if err := <-done; err != nil {
				t.Fatalf("first Cmd: %v", err)
			}
		}

		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		if _, err := c.Cmd(ctx2, "NOOP"); err != nil {
			t.Errorf("second Cmd failed after the first one succeeded: %v", err)
		}
	})
}
