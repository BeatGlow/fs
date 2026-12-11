package v4

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

// watchdog bounds how long a test waits for something that must be prompt,
// so a regression fails the test instead of hanging it.
const watchdog = 5 * time.Second

// recv returns the value from ch, or fails the test after the watchdog.
func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(watchdog):
		t.Fatalf("%s did not happen within %v", what, watchdog)
		panic("unreachable")
	}
}

// brokenTransport returns a transport whose connection has died and whose
// later dials block until their context ends. The returned channel receives
// one value each time a dial starts blocking.
func brokenTransport(t *testing.T) (*transport, <-chan struct{}) {
	t.Helper()
	var dials atomic.Int32
	dialing := make(chan struct{}, 8)
	cfg := proto.Config{
		Addr:         "test:2049",
		RetryTimeout: time.Hour,
		Dialer: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				c, s := net.Pipe()
				_ = s.Close() // the client sees EOF and dies
				return c, nil
			}
			dialing <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	tp, err := newTransport(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tp.close)
	recv(t, tp.current().Done(), "the first connection dying")
	return tp, dialing
}

// startReconnect runs a reconnect that stays stuck in its dial.
func startReconnect(t *testing.T, tp *transport, dialing <-chan struct{}) <-chan error {
	t.Helper()
	errc := make(chan error, 1)
	go func() { errc <- tp.reconnect(t.Context()) }()
	recv(t, dialing, "the reconnect starting to dial")
	return errc
}

// TestTransportCloseDuringReconnect covers M3: close does not wait for a
// reconnect in progress, and ends it.
func TestTransportCloseDuringReconnect(t *testing.T) {
	t.Parallel()
	// In a bubble the watchdog only fires when the test is truly stuck, not
	// when a loaded runner is slow.
	synctest.Test(t, func(t *testing.T) {
		tp, dialing := brokenTransport(t)
		errc := startReconnect(t, tp, dialing)

		closed := make(chan struct{})
		go func() { tp.close(); close(closed) }()
		recv(t, closed, "close returning while a reconnect is in progress")
		if err := recv(t, errc, "the reconnect ending after close"); !errors.Is(err, sunrpc.ErrClosed) {
			t.Errorf("reconnect after close = %v, want an error wrapping sunrpc.ErrClosed", err)
		}
		if err := tp.reconnect(t.Context()); !errors.Is(err, sunrpc.ErrClosed) {
			t.Errorf("reconnect on a closed transport = %v, want an error wrapping sunrpc.ErrClosed", err)
		}
	})
}

// TestTransportWaitersHonourCtxDuringReconnect covers M3: while one reconnect
// is stuck, another reconnect and an RPC return promptly, the reconnect with
// its context's error.
func TestTransportWaitersHonourCtxDuringReconnect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tp, dialing := brokenTransport(t)
		errc := startReconnect(t, tp, dialing)

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		waiter := make(chan error, 1)
		go func() { waiter <- tp.reconnect(ctx) }()
		if err := recv(t, waiter, "a waiting reconnect giving up with its ctx"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("second reconnect = %v, want context.DeadlineExceeded", err)
		}

		rpcDone := make(chan error, 1)
		go func() {
			_, err := tp.call(t.Context(), new(nfs4.Compound).PutRootFH())
			rpcDone <- err
		}()
		if err := recv(t, rpcDone, "an RPC returning during a reconnect"); !errors.Is(err, session.ErrConnLost) {
			t.Errorf("call during a reconnect = %v, want session.ErrConnLost", err)
		}

		tp.close()
		if err := recv(t, errc, "the stuck reconnect ending after close"); !errors.Is(err, sunrpc.ErrClosed) {
			t.Errorf("stuck reconnect after close = %v, want an error wrapping sunrpc.ErrClosed", err)
		}
	})
}
