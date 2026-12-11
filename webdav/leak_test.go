package webdav

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

// The tests here run in a [synctest] bubble, which does not return until every
// goroutine started inside it has exited. A goroutine the file system or the
// server leaves behind after Close therefore fails the test.

// TestNoLeakAfterClose does a bit of everything a caller does, then closes the
// file system and the server.
func TestNoLeakAfterClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := fakeFSMem(t, nil, nil)
		if _, err := f.ReadDir("music"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Stat("a.txt"); err != nil {
			t.Fatal(err)
		}
		if b, err := f.ReadFile("a.txt"); err != nil || string(b) != "0123456789" {
			t.Fatalf("ReadFile = %q, %v", b, err)
		}
		file, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, file); err != nil || n != 1<<16 {
			t.Fatalf("read %d bytes, %v", n, err)
		}
		_ = file.Close()
		if _, err := f.Changes(context.Background(), ".", ""); err != nil {
			t.Fatalf("Changes: %v", err)
		}
		// A file left open at Close must not keep anything running.
		if _, err := f.Open("a.txt"); err != nil {
			t.Fatal(err)
		}
	})
}

// TestNoLeakCancelledInFlight lets a deadline end a listing the server stalls
// on.
func TestNoLeakCancelledInFlight(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := fakeFSMem(t, nil, &Options{RetryTimeout: -1})
		srv.Faults().Add(davtest.Fault{Kind: davtest.FaultStall, Method: "PROPFIND", Count: -1})
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		start := time.Now()
		if _, err := f.ReadDirContext(ctx, "music"); err == nil {
			t.Error("stalled listing succeeded")
		}
		if d := time.Since(start); d != 10*time.Second {
			t.Errorf("returned after %v, want the 10s deadline", d)
		}
	})
}

// TestNoLeakCloseInterruptsRead closes the file system while a read waits on a
// stalled server. The read ends with an error and nothing is left running.
func TestNoLeakCloseInterruptsRead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := fakeFSMem(t, nil, &Options{RetryTimeout: -1})
		file, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		srv.Faults().Add(davtest.Fault{Kind: davtest.FaultStall, Method: "GET", After: 4, Count: -1})
		errc := make(chan error, 1)
		go func() { _, err := file.(io.ReaderAt).ReadAt(make([]byte, 5000), 0); errc <- err }()
		synctest.Wait() // the read is blocked on the stalled body
		start := time.Now()
		_ = f.Close()
		if err := <-errc; err == nil {
			t.Error("read after Close succeeded")
		}
		// Close ends the read; the stall timeout, 30s of fake time, did not.
		if d := time.Since(start); d != 0 {
			t.Errorf("the read ended %v after Close, want at once", d)
		}
	})
}
