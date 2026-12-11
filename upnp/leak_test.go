package upnp

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

// The tests here run in a [synctest] bubble, which does not return until every
// goroutine started inside it has exited. A goroutine the file system or the
// server leaves behind after Close therefore fails the test.

// TestNoLeakAfterClose browses, stats and reads, then closes the file system
// and the server.
func TestNoLeakAfterClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, f := dialMem(t, library(), WithPageSize(2))
		if _, err := f.ReadDir(album); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Stat("Photos"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.SystemUpdateID(t.Context()); err != nil {
			t.Fatal(err)
		}
		fl, err := f.Open(album + "/02 Second.mp3")
		if err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, fl); err != nil || n != 5000 {
			t.Fatalf("read %d bytes, %v", n, err)
		}
		_ = fl.Close()
		// A file left open at Close must not keep anything running.
		if _, err := f.Open(album + "/02 Second.mp3"); err != nil {
			t.Fatal(err)
		}
	})
}

// TestNoLeakCancelledInFlight cancels a call while the server sits on it, and
// closes the file system with another call still in flight.
func TestNoLeakCancelledInFlight(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, f := dialMem(t, library())
		s.Lock()
		s.Delay = time.Hour
		s.Unlock()

		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 2)
		go func() { _, err := f.ReadDirContext(ctx, "Photos"); errc <- err }()
		go func() { _, err := f.ReadDir("Photos"); errc <- err }()
		synctest.Wait() // both calls wait on the server
		cancel()
		if err := <-errc; err == nil {
			t.Error("cancelled call succeeded")
		}
		start := time.Now()
		_ = f.Close()
		if err := <-errc; err == nil {
			t.Error("call in flight at Close succeeded")
		}
		// Close ends the call; the call timeout, in fake time, did not.
		if d := time.Since(start); d != 0 {
			t.Errorf("the call ended %v after Close, want at once", d)
		}
	})
}
