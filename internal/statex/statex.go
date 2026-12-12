// Package statex delivers connection state changes to the function an
// application gave fs.WithStateFunc. Protocol packages hold one [*Reporter]
// per file system and call [Reporter.Set] or [Reporter.Observe] as their
// connection changes, and [Reporter.Close] from their Close.
//
// A nil *Reporter is valid and does nothing, so a file system opened without
// fs.WithStateFunc pays one nil check per call.
package statex

import (
	"context"
	"errors"
	"sync"

	"github.com/BeatGlow/fs"
)

// queueLen bounds the changes waiting for delivery. When it is full the
// oldest waiting change is dropped, so the newest state always arrives.
const queueLen = 16

// none is the last state before the first Set.
const none fs.State = -1

type change struct {
	state fs.State
	err   error
}

// Reporter serializes state changes to one callback. The callback runs on a
// goroutine that the Reporter starts when a change is queued and that exits
// once the queue is empty, so no goroutine is left after the last delivery.
type Reporter struct {
	f func(fs.State, error)

	mu      sync.Mutex
	last    fs.State // last state accepted for delivery
	queue   []change
	running bool // a delivery goroutine is active
	closed  bool

	done chan struct{} // closed once StateClosed has been delivered
}

// New returns a Reporter that calls f, or nil when f is nil.
func New(f func(fs.State, error)) *Reporter {
	if f == nil {
		return nil
	}
	return &Reporter{f: f, last: none, done: make(chan struct{})}
}

// FromConfig returns a Reporter for cfg.StateFunc, or nil when cfg or its
// StateFunc is nil.
func FromConfig(cfg *fs.OpenConfig) *Reporter {
	if cfg == nil {
		return nil
	}
	return New(cfg.StateFunc)
}

// Set reports state s with the error behind it. A repeat of the last state is
// dropped, and so is every Set after Close. s must not be [fs.StateClosed]:
// use Close. Set never blocks on the callback.
func (r *Reporter) Set(s fs.State, err error) {
	if r == nil || s == fs.StateClosed {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || s == r.last {
		return
	}
	r.enqueue(change{s, err})
}

// Observe reports the state that the outcome err of a request or ping made
// with ctx implies, as [StateOf] maps it. An outcome that says nothing about
// the connection changes nothing, and neither does any outcome once ctx is
// done: a call that ran out of the caller's time says nothing about the
// server. ctx may be nil.
func (r *Reporter) Observe(ctx context.Context, err error) {
	if r == nil || (ctx != nil && ctx.Err() != nil) {
		return
	}
	if s, ok := StateOf(err); ok {
		r.Set(s, err)
	}
}

// Fail reports the state that a failed open or reconnect with err leaves
// the file system in. Unlike [Reporter.Observe], an error that only shows
// the server answered (a missing share or export) or that fits no class
// gives [fs.StateUnreachable], since the file system is not usable. A
// cancelled call or a closed file system reports nothing: they say nothing
// about the server.
func (r *Reporter) Fail(err error) {
	if r == nil || err == nil || errors.Is(err, context.Canceled) || errors.Is(err, fs.ErrClosed) {
		return
	}
	s, ok := StateOf(err)
	if !ok || s == fs.StateConnected {
		s = fs.StateUnreachable
	}
	r.Set(s, err)
}

// Close reports [fs.StateClosed] and returns once it, and every change
// queued before it, has been delivered. StateClosed is delivered exactly once
// however often Close is called, and nothing is delivered after it. A second
// Close, from any goroutine, also waits for the delivery and returns at once
// when it is done.
//
// Close must not be called from the callback: it would wait for itself.
func (r *Reporter) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		r.enqueue(change{state: fs.StateClosed})
	}
	r.mu.Unlock()
	<-r.done
}

// enqueue adds c, dropping the oldest waiting change when the queue is full,
// and starts a delivery goroutine if none is running. r.mu is held.
func (r *Reporter) enqueue(c change) {
	if len(r.queue) == queueLen {
		r.queue = append(r.queue[:0], r.queue[1:]...)
	}
	r.queue = append(r.queue, c)
	r.last = c.state
	if !r.running {
		r.running = true
		go r.deliver()
	}
}

// deliver calls the callback for each queued change, without r.mu held,
// until the queue is empty.
func (r *Reporter) deliver() {
	for {
		r.mu.Lock()
		if len(r.queue) == 0 {
			r.running = false
			r.mu.Unlock()
			return
		}
		c := r.queue[0]
		r.queue = r.queue[1:]
		r.mu.Unlock()
		r.f(c.state, c.err)
		if c.state == fs.StateClosed {
			close(r.done)
		}
	}
}

// StateOf maps the outcome of a request or ping to the state it implies.
// ok is false when the outcome says nothing about the connection: a
// cancelled call, or an error that fits no class.
//
//   - nil, and errors that show the server answered (permission, not found,
//     unsupported): [fs.StateConnected].
//   - [fs.ClassAuth]: [fs.StateAuthRequired].
//   - [fs.ClassTrust]: [fs.StateTrustRequired].
//   - [fs.ClassUnreachable], [fs.ClassTimeout] and [fs.ClassServerChanged]:
//     [fs.StateUnreachable].
func StateOf(err error) (s fs.State, ok bool) {
	if err == nil {
		return fs.StateConnected, true
	}
	if errors.Is(err, fs.ErrClosed) {
		return 0, false
	}
	switch fs.Classify(err) {
	case fs.ClassAuth:
		return fs.StateAuthRequired, true
	case fs.ClassTrust:
		return fs.StateTrustRequired, true
	case fs.ClassUnreachable, fs.ClassTimeout, fs.ClassServerChanged:
		return fs.StateUnreachable, true
	case fs.ClassPermission, fs.ClassNotFound, fs.ClassUnsupported:
		return fs.StateConnected, true
	}
	return 0, false
}
