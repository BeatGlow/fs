package httpx

import (
	"context"
	gofs "io/fs"
)

// Slots is the open-file semaphore behind MaxOpenFiles: one token per
// regular file open at once.
type Slots struct{ ch chan struct{} }

// NewSlots returns a semaphore of n slots. n must be positive.
func NewSlots(n int) *Slots { return &Slots{ch: make(chan struct{}, n)} }

// Acquire waits for a free slot. It returns ctx.Err() when ctx ends first
// (a nil ctx never ends) and [io/fs.ErrClosed] when closed ends first, so a
// file system that is closed wakes the callers still waiting. A free slot
// is taken even if ctx is done or closed has ended.
func (s *Slots) Acquire(ctx context.Context, closed <-chan struct{}) error {
	select {
	case s.ch <- struct{}{}:
		return nil
	default:
	}
	var done <-chan struct{}
	if ctx != nil {
		done = ctx.Done()
	}
	select {
	case s.ch <- struct{}{}:
		return nil
	case <-done:
		return ctx.Err()
	case <-closed:
		return gofs.ErrClosed
	}
}

// Release frees a slot taken by Acquire. The caller releases each slot
// exactly once.
func (s *Slots) Release() { <-s.ch }
