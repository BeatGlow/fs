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
// credits each response grants. Every request in this version charges one
// credit; multi-credit requests come with large reads.
type window struct {
	mu    sync.Mutex
	next  uint64
	limit uint64
	wake  chan struct{} // closed and replaced when credits arrive
}

func newWindow() *window { return &window{limit: 1, wake: make(chan struct{})} }

// acquire takes the lowest available message id, waiting for credits if
// none is free. It gives up when ctx ends or done is closed.
func (w *window) acquire(ctx context.Context, done <-chan struct{}) (uint64, error) {
	for {
		w.mu.Lock()
		if w.next < w.limit {
			id := w.next
			w.next++
			w.mu.Unlock()
			return id, nil
		}
		wake := w.wake
		w.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-done:
			return 0, ErrClosed
		}
	}
}

// grant adds n credits to the window.
func (w *window) grant(n uint16) {
	if n == 0 {
		return
	}
	w.mu.Lock()
	w.limit = min(w.limit+uint64(n), w.next+maxCredits)
	close(w.wake)
	w.wake = make(chan struct{})
	w.mu.Unlock()
}

// available returns the number of unused message ids.
func (w *window) available() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.limit - w.next
}
