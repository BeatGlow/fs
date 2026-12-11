package session

import (
	"context"
	"sync"
)

// maxCredits caps the number of unused message ids the client keeps, so a
// server granting absurd amounts cannot push the window far ahead.
const maxCredits = 8192

// window is the client's sequence window (MS-SMB2 section 3.2.4.1.6): the
// ids in [next, limit) may be used. It starts as {0} and grows by the
// credits each response grants. A multi-credit request takes a range of
// consecutive ids (section 3.2.4.1.5).
type window struct {
	mu    sync.Mutex
	next  uint64
	limit uint64

	// wakeCh is closed and replaced when credits arrive or a request
	// stops counting as in flight.
	wakeCh chan struct{}
}

func newWindow() *window { return &window{limit: 1, wakeCh: make(chan struct{})} }

// acquire takes n consecutive message ids, the lowest available, waiting
// for credits if too few are free. idle reports whether no request is in
// flight; then no credits can arrive and acquire fails instead of waiting.
// It gives up when ctx ends or done is closed.
func (w *window) acquire(ctx context.Context, done <-chan struct{}, n uint64, idle func() bool) (uint64, error) {
	for {
		w.mu.Lock()
		if w.limit-w.next >= n {
			id := w.next
			w.next += n
			w.mu.Unlock()
			return id, nil
		}
		wake := w.wakeCh
		w.mu.Unlock()
		if idle() {
			// The reader adds a response's credits before it settles the
			// request, so the credits of the request that just left are in
			// the window now. Look again before giving up.
			w.mu.Lock()
			short := w.limit-w.next < n
			w.mu.Unlock()
			if short {
				return 0, ErrNoCredits
			}
			continue
		}
		select {
		case <-wake:
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-done:
			return 0, ErrClosed
		}
	}
}

// grant adds n credits to the window and wakes the waiters, even for
// n == 0: the response that brought it may have been the last one in
// flight, which a waiter must learn to stop waiting.
func (w *window) grant(n uint16) {
	w.add(n)
	w.wake()
}

// wake wakes the waiters without adding credits, so they look again
// whether anything is still in flight.
func (w *window) wake() {
	w.mu.Lock()
	close(w.wakeCh)
	w.wakeCh = make(chan struct{})
	w.mu.Unlock()
}

// add adds n credits to the window without waking the waiters; a wake
// must follow.
func (w *window) add(n uint16) {
	w.mu.Lock()
	w.limit = min(w.limit+uint64(n), w.next+maxCredits)
	w.mu.Unlock()
}

// available returns the number of unused message ids.
func (w *window) available() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.limit - w.next
}
