package ftp

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestTLSStateRace: on an anonymous login, one protected transfer that is
// slow to start succeeds while another one's data connection is refused.
// The two outcomes must not both stick: the file system ends in one mode,
// and a later read does not dial TLS connections in a loop.
func TestTLSStateRace(t *testing.T) {
	t.Parallel()
	var (
		calls   atomic.Int32
		started = make(chan struct{})
		gate    = make(chan struct{})
		once    sync.Once
	)
	o := &ftptest.Options{
		TLS: ftptest.TLSExplicit,
		BlockData: func() bool {
			if calls.Add(1) == 1 {
				close(started)
				<-gate // the first data connection waits for the second to fail
				return false
			}
			once.Do(func() { close(gate) })
			return true
		},
	}
	srv := start(t, testTree(), o)
	f := dialURL(t, urlFor(srv, "ftp", "/", "maxconns=4"), pfs.WithRootCAs(srv.RootCAs),
		WithTimeouts(2*time.Second, 2*time.Second, 5*time.Second, 0))

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = f.ReadFile("medium.bin")
	}()
	<-started
	go func() {
		defer wg.Done()
		_, _ = f.ReadFile("big.bin")
	}()
	wg.Wait()

	t0 := time.Now()
	done := make(chan error, 1)
	go func() { _, err := f.ReadFile("hello.txt"); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("later ReadFile: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ReadFile did not return")
	}
	if d := time.Since(t0); d > 3*time.Second {
		t.Errorf("later ReadFile took %v", d)
	}
	if n := srv.Count("AUTH"); n > 10 {
		t.Errorf("server saw %d AUTH commands, want a handful", n)
	}
}
