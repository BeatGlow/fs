// Package statetest helps tests of the HTTP-based packages check the states
// that a file system reports to fs.WithStateFunc, and fail requests on
// demand.
package statetest

import (
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
)

// Recorder collects the states reported to fs.WithStateFunc.
type Recorder struct {
	mu     sync.Mutex
	states []fs.State
	ch     chan struct{}
}

// NewRecorder returns an empty Recorder.
func NewRecorder() *Recorder { return &Recorder{ch: make(chan struct{}, 64)} }

// Record is the function to give to fs.WithStateFunc.
func (r *Recorder) Record(s fs.State, _ error) {
	r.mu.Lock()
	r.states = append(r.states, s)
	r.mu.Unlock()
	select {
	case r.ch <- struct{}{}:
	default:
	}
}

// Option returns the fs.WithStateFunc option for r.
func (r *Recorder) Option() fs.OpenOption { return fs.WithStateFunc(r.Record) }

// Snapshot returns the states reported so far.
func (r *Recorder) Snapshot() []fs.State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.states)
}

// Await waits until r holds at least len(want) states and fails the test
// unless the first ones are want.
func (r *Recorder) Await(t *testing.T, want ...fs.State) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for len(r.Snapshot()) < len(want) {
		select {
		case <-r.ch:
		case <-deadline:
			t.Fatalf("states = %v, want %v", r.Snapshot(), want)
		}
	}
	if got := r.Snapshot(); !slices.Equal(got[:len(want)], want) {
		t.Fatalf("states = %v, want %v", got, want)
	}
}

// Settled is Await followed by a short wait, and fails unless the states are
// exactly want.
func (r *Recorder) Settled(t *testing.T, want ...fs.State) {
	t.Helper()
	r.Await(t, want...)
	time.Sleep(50 * time.Millisecond)
	if got := r.Snapshot(); !slices.Equal(got, want) {
		t.Fatalf("states = %v, want exactly %v", got, want)
	}
}

// Exactly fails the test unless the states reported so far are exactly want.
// It does not wait: use it after a call that returns only once the states
// are delivered, such as Close or a failed Dial.
func (r *Recorder) Exactly(t *testing.T, want ...fs.State) {
	t.Helper()
	if got := r.Snapshot(); !slices.Equal(got, want) {
		t.Fatalf("states = %v, want exactly %v", got, want)
	}
}

// Flaky is a [http.RoundTripper] that fails on demand. The zero value passes
// requests to [http.DefaultTransport].
type Flaky struct {
	// Next carries the requests that are not failed. Nil means
	// [http.DefaultTransport].
	Next http.RoundTripper

	// Down makes every request fail as a refused connection does.
	Down atomic.Bool

	// Hang makes every request wait until its context ends.
	Hang atomic.Bool

	// Reset fails this many requests with a connection reset, which the
	// client retries, then passes requests again.
	Reset atomic.Int32

	// Calls counts the requests that reached the transport.
	Calls atomic.Int32
}

// RoundTrip implements [http.RoundTripper].
func (f *Flaky) RoundTrip(req *http.Request) (*http.Response, error) {
	f.Calls.Add(1)
	switch {
	case f.Down.Load():
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	case f.Hang.Load():
		<-req.Context().Done()
		return nil, req.Context().Err()
	case f.Reset.Add(-1) >= 0:
		return nil, &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	}
	f.Reset.Store(0)
	next := f.Next
	if next == nil {
		next = http.DefaultTransport
	}
	return next.RoundTrip(req)
}

// CloseIdleConnections closes the idle connections of the next transport.
func (f *Flaky) CloseIdleConnections() {
	next := f.Next
	if next == nil {
		next = http.DefaultTransport
	}
	if c, ok := next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
