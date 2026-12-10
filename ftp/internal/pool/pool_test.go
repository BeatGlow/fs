package pool

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type fakeConn struct {
	id     int
	broken atomic.Bool
	closed atomic.Bool
}

func (c *fakeConn) Broken() bool { return c.broken.Load() }
func (c *fakeConn) Close() error { c.closed.Store(true); return nil }

var errLimit = errors.New("too many connections")

// dialer counts dials and can refuse beyond a server limit.
type dialer struct {
	mu    sync.Mutex
	n     int
	limit int // refuse when this many are open; 0: no limit
	open  func() int
}

func (d *dialer) dial(context.Context) (*fakeConn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.limit > 0 && d.open() > d.limit {
		return nil, errLimit
	}
	d.n++
	return &fakeConn{id: d.n}, nil
}

func newPool(t *testing.T, d *dialer, cfg Config[*fakeConn]) *Pool[*fakeConn] {
	t.Helper()
	cfg.Dial = d.dial
	if cfg.IsLimit == nil {
		cfg.IsLimit = func(err error) bool { return errors.Is(err, errLimit) }
	}
	p := New(cfg)
	d.open = func() int { o, _ := p.Stats(); return o }
	t.Cleanup(p.Close)
	return p
}

func TestGetReusesIdle(t *testing.T) {
	t.Parallel()
	d := &dialer{}
	p := newPool(t, d, Config[*fakeConn]{Max: 2})
	ctx := context.Background()
	c1, err := p.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p.Put(c1)
	c2, err := p.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if c2 != c1 || d.n != 1 {
		t.Errorf("Get after Put = conn %d with %d dials, want conn 1 and 1 dial", c2.id, d.n)
	}
	c2.broken.Store(true)
	p.Put(c2)
	if !c2.closed.Load() {
		t.Error("Put(broken) did not close the connection")
	}
	if open, idle := p.Stats(); open != 0 || idle != 0 {
		t.Errorf("Stats() = %d, %d after a broken Put, want 0, 0", open, idle)
	}
}

func TestGetWaitsForSlot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := &dialer{}
		p := newPool(t, d, Config[*fakeConn]{Max: 1})
		ctx := context.Background()
		c1, err := p.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan *fakeConn)
		go func() {
			c, err := p.Get(ctx)
			if err != nil {
				t.Errorf("Get: %v", err)
			}
			got <- c
		}()
		synctest.Wait()
		select {
		case <-got:
			t.Fatal("Get returned while the pool was full")
		default:
		}
		p.Put(c1)
		if c := <-got; c != c1 {
			t.Errorf("waiting Get = conn %d, want conn 1", c.id)
		}

		tctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if _, err := p.Get(tctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Get on a full pool = %v, want DeadlineExceeded", err)
		}
	})
}

func TestIdleChecks(t *testing.T) {
	t.Parallel()
	now := time.Unix(0, 0)
	var checks atomic.Int32
	failCheck := atomic.Bool{}
	d := &dialer{}
	p := newPool(t, d, Config[*fakeConn]{
		Max: 1, KeepAlive: 10 * time.Second, MaxIdle: time.Minute,
		Now: func() time.Time { return now },
		Check: func(context.Context, *fakeConn) error {
			checks.Add(1)
			if failCheck.Load() {
				return errors.New("dead")
			}
			return nil
		},
	})
	ctx := context.Background()
	c, _ := p.Get(ctx)
	p.Put(c)

	now = now.Add(5 * time.Second) // fresh: no check
	c, _ = p.Get(ctx)
	if checks.Load() != 0 || c.id != 1 {
		t.Errorf("after 5s: %d checks, conn %d; want 0 checks, conn 1", checks.Load(), c.id)
	}
	p.Put(c)

	now = now.Add(20 * time.Second) // past KeepAlive: checked, kept
	c, _ = p.Get(ctx)
	if checks.Load() != 1 || c.id != 1 {
		t.Errorf("after 20s: %d checks, conn %d; want 1 check, conn 1", checks.Load(), c.id)
	}
	p.Put(c)

	now = now.Add(20 * time.Second) // check fails: redial
	failCheck.Store(true)
	c, _ = p.Get(ctx)
	if c.id != 2 {
		t.Errorf("after a failed check: conn %d, want a new conn 2", c.id)
	}
	p.Put(c)

	failCheck.Store(false)
	now = now.Add(2 * time.Minute) // past MaxIdle: closed without a check
	before := checks.Load()
	c, _ = p.Get(ctx)
	if c.id != 3 || checks.Load() != before {
		t.Errorf("after MaxIdle: conn %d, %d new checks; want conn 3, no check", c.id, checks.Load()-before)
	}
	p.Put(c)
}

func TestLimitLowersCap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := &dialer{limit: 2}
		p := newPool(t, d, Config[*fakeConn]{Max: 4})
		ctx := context.Background()
		c1, _ := p.Get(ctx)
		c2, _ := p.Get(ctx)
		got := make(chan *fakeConn, 1)
		go func() {
			c, err := p.Get(ctx)
			if err != nil {
				t.Errorf("Get: %v", err)
			}
			got <- c
		}()
		synctest.Wait()
		if m := p.Max(); m != 2 {
			t.Errorf("Max() = %d after a refused login, want 2", m)
		}
		p.Put(c1)
		if c := <-got; c != c1 {
			t.Errorf("Get after the cap fell = conn %d, want the returned conn 1", c.id)
		}
		p.Put(c2)
	})
}

func TestDialErrorReturned(t *testing.T) {
	t.Parallel()
	want := errors.New("refused")
	p := New(Config[*fakeConn]{Max: 1, Dial: func(context.Context) (*fakeConn, error) { return nil, want }})
	if _, err := p.Get(context.Background()); !errors.Is(err, want) {
		t.Errorf("Get() error = %v, want %v", err, want)
	}
	if open, _ := p.Stats(); open != 0 {
		t.Errorf("open = %d after a failed dial, want 0", open)
	}
	// A limit error with nothing open is returned too, not waited on.
	p = New(Config[*fakeConn]{Max: 2, Dial: func(context.Context) (*fakeConn, error) { return nil, errLimit },
		IsLimit: func(error) bool { return true }})
	if _, err := p.Get(context.Background()); !errors.Is(err, errLimit) {
		t.Errorf("Get() error = %v, want errLimit", err)
	}
}

func TestClose(t *testing.T) {
	t.Parallel()
	d := &dialer{}
	p := newPool(t, d, Config[*fakeConn]{Max: 2})
	ctx := context.Background()
	idle, _ := p.Get(ctx)
	busy, _ := p.Get(ctx)
	p.Put(idle)
	p.Close()
	p.Close()
	if !idle.closed.Load() {
		t.Error("Close left the idle connection open")
	}
	if _, err := p.Get(ctx); !errors.Is(err, ErrClosed) {
		t.Errorf("Get after Close = %v, want ErrClosed", err)
	}
	p.Put(busy)
	if !busy.closed.Load() {
		t.Error("Put after Close did not close the connection")
	}
	p.Discard(&fakeConn{})
}

func TestAdopt(t *testing.T) {
	t.Parallel()
	d := &dialer{}
	p := newPool(t, d, Config[*fakeConn]{Max: 1})
	outside := &fakeConn{id: 99}
	p.Adopt(outside)
	if open, _ := p.Stats(); open != 1 {
		t.Errorf("open = %d after Adopt, want 1", open)
	}
	p.Put(outside)
	if c, err := p.Get(context.Background()); err != nil || c != outside || d.n != 0 {
		t.Errorf("Get after Adopt and Put = %v, %v with %d dials; want the adopted conn", c, err, d.n)
	}
}

// slowConn takes a second to close, as a QUIT the server never answers.
type slowConn struct{ fakeConn }

func (c *slowConn) Close() error { time.Sleep(time.Second); return nil }

func TestCloseIdleInParallel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := New(Config[*slowConn]{
			Dial: func(context.Context) (*slowConn, error) { return &slowConn{}, nil },
			Max:  4,
		})
		ctx := context.Background()
		var conns []*slowConn
		for range 4 {
			c, err := p.Get(ctx)
			if err != nil {
				t.Fatal(err)
			}
			conns = append(conns, c)
		}
		for _, c := range conns {
			p.Put(c)
		}
		start := time.Now()
		p.Close()
		if got := time.Since(start); got != time.Second {
			t.Errorf("Close of 4 idle connections took %v, want 1s (in parallel)", got)
		}
		if open, idle := p.Stats(); open != 0 || idle != 0 {
			t.Errorf("after Close: open %d, idle %d, want 0, 0", open, idle)
		}
	})
}
