// Package pool keeps a bounded set of logged-in FTP control connections.
// FTP runs one command at a time per connection, so concurrency comes from
// holding several. Servers limit logins per address, so the bound is
// small and is lowered when the server refuses a login for that reason.
package pool

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrClosed is returned after Close.
var ErrClosed = errors.New("ftp: pool closed")

// Conn is what the pool holds.
type Conn interface {
	// Broken reports whether the connection must be thrown away.
	Broken() bool
	// Close closes the connection politely.
	Close() error
}

// Config sets up a Pool.
type Config[C Conn] struct {
	// Dial makes a new logged-in connection.
	Dial func(ctx context.Context) (C, error)

	// Check tests a connection that sat idle longer than KeepAlive, for
	// example with NOOP. Nil skips the test.
	Check func(ctx context.Context, c C) error

	// IsLimit reports whether a Dial error means the server refused
	// because of too many connections.
	IsLimit func(err error) bool

	// Max bounds the connections open at once, idle ones included.
	Max int

	// KeepAlive is how long a connection may sit idle before Check runs on
	// reuse. Not positive: never check.
	KeepAlive time.Duration

	// MaxIdle closes connections idle longer. Not positive: no limit.
	MaxIdle time.Duration

	// Now returns the time; nil uses time.Now.
	Now func() time.Time
}

type idleConn[C Conn] struct {
	c     C
	since time.Time
}

// Pool hands out connections. It is safe for concurrent use.
type Pool[C Conn] struct {
	cfg Config[C]

	mu     sync.Mutex
	max    int // current cap, lowered on limit errors
	open   int // connections dialed and not closed, idle ones included
	idle   []idleConn[C]
	wake   chan struct{} // closed when a slot frees up; nil while nobody waits
	closed bool
}

// New returns a pool. cfg.Max below 1 counts as 1.
func New[C Conn](cfg Config[C]) *Pool[C] {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Pool[C]{cfg: cfg, max: max(cfg.Max, 1)}
}

// Get returns a connection: an idle one if there is one, else a new one if
// the cap allows, else it waits until one is returned or ctx ends.
func (p *Pool[C]) Get(ctx context.Context) (C, error) {
	var zero C
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return zero, ErrClosed
		}
		if n := len(p.idle); n > 0 {
			ic := p.idle[n-1]
			p.idle = p.idle[:n-1]
			p.mu.Unlock()
			c, ok := p.revive(ctx, ic)
			if ok {
				return c, nil
			}
			continue
		}
		if p.open < p.max {
			p.open++
			p.mu.Unlock()
			c, err := p.cfg.Dial(ctx)
			if err != nil {
				p.mu.Lock()
				p.open--
				if p.cfg.IsLimit != nil && p.cfg.IsLimit(err) && p.open > 0 {
					// The server allows no more than are open now; wait
					// for one of those instead.
					p.max = p.open
					p.signal()
					p.mu.Unlock()
					continue
				}
				p.signal()
				p.mu.Unlock()
				return zero, err
			}
			return c, nil
		}
		if p.wake == nil {
			p.wake = make(chan struct{})
		}
		wake := p.wake
		p.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
}

// revive checks an idle connection before handing it out. A connection
// idle too long, or failing Check, is closed.
func (p *Pool[C]) revive(ctx context.Context, ic idleConn[C]) (C, bool) {
	idle := p.cfg.Now().Sub(ic.since)
	ok := !ic.c.Broken()
	if ok && p.cfg.MaxIdle > 0 && idle > p.cfg.MaxIdle {
		ok = false
	}
	if ok && p.cfg.Check != nil && p.cfg.KeepAlive > 0 && idle > p.cfg.KeepAlive {
		ok = p.cfg.Check(ctx, ic.c) == nil && !ic.c.Broken()
	}
	if !ok {
		p.discard(ic.c)
	}
	return ic.c, ok
}

// Adopt takes in c, a connection dialed outside the pool, as if it had
// come from Get: it counts against the cap and goes back with Put.
func (p *Pool[C]) Adopt(_ C) {
	p.mu.Lock()
	p.open++
	p.mu.Unlock()
}

// Put returns c. A broken connection, or any after Close, is closed.
func (p *Pool[C]) Put(c C) {
	p.mu.Lock()
	if p.closed || c.Broken() {
		p.mu.Unlock()
		p.discard(c)
		return
	}
	p.idle = append(p.idle, idleConn[C]{c: c, since: p.cfg.Now()})
	p.signal()
	p.mu.Unlock()
}

// Discard closes c, which came from Get, and frees its slot.
func (p *Pool[C]) Discard(c C) { p.discard(c) }

func (p *Pool[C]) discard(c C) {
	_ = c.Close()
	p.mu.Lock()
	p.open--
	p.signal()
	p.mu.Unlock()
}

// signal wakes waiters. p.mu must be held. The channel is made by the
// first waiter, so a pool nobody waits on allocates none.
func (p *Pool[C]) signal() {
	if p.wake != nil {
		close(p.wake)
		p.wake = nil
	}
}

// Max returns the current cap.
func (p *Pool[C]) Max() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.max
}

// Stats returns the open and idle connection counts.
func (p *Pool[C]) Stats() (open, idle int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.open, len(p.idle)
}

// Close closes the idle connections and makes Get fail. Connections in
// use are closed when they are returned. The idle ones are closed at the
// same time, so that Close takes as long as the slowest of them and not
// the sum: a Conn.Close may wait for a server that never answers QUIT.
func (p *Pool[C]) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	idle := p.idle
	p.idle = nil
	p.signal()
	p.mu.Unlock()
	var wg sync.WaitGroup
	for _, ic := range idle {
		wg.Go(func() { p.discard(ic.c) })
	}
	wg.Wait()
}
