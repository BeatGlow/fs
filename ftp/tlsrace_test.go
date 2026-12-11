package ftp

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/data"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestTLSStateRace: on an anonymous login, one protected transfer that is
// slow to start succeeds while another one's data connection is refused.
// The two outcomes must not both stick: the file system ends in one mode,
// and a later read does not dial TLS connections in a loop.
//
// Which outcome wins depends on which transfer the client finishes handling
// first, so the checks follow the mode the file system ended in. In plain
// text the later read works, since the server refuses only protected data
// connections. Once TLS has proven to work, a refused protected connection
// is an error and not a reason to drop TLS, so the later read fails. The
// "refusal late" case delays the refusal, which makes the TLS outcome likely.
// The test runs in a synctest bubble over an in-memory network, so the delay
// and the timeouts are on a fake clock and a loaded runner changes nothing.
func TestTLSStateRace(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		delay time.Duration // before the second data connection is refused
	}{
		{"refusal early", 0},
		{"refusal late", 300 * time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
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
						once.Do(func() {
							close(gate)
							time.Sleep(tt.delay)
						})
						return true
					},
				}
				srv, dial := memStart(t, testTree(), o)
				f := dialURL(t, urlFor(srv, "ftp", "/", "maxconns=4"), dial, fs.WithRootCAs(srv.RootCAs),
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

				state := f.c.tlsState.Load()
				if state != tlsPlain && state != tlsProven {
					t.Fatalf("TLS state %d after the race, want plain (%d) or proven (%d)", state, tlsPlain, tlsProven)
				}

				t0 := time.Now()
				done := make(chan error, 1)
				go func() { _, err := f.ReadFile("hello.txt"); done <- err }()
				var err error
				select {
				case err = <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("ReadFile did not return")
				}
				switch state {
				case tlsPlain:
					if err != nil {
						t.Errorf("later ReadFile in plain text: %v", err)
					}
				case tlsProven:
					if !errors.Is(err, data.ErrDial) {
						t.Errorf("later ReadFile with TLS proven = %v, want a refused data connection", err)
					}
					if got := f.c.tlsState.Load(); got != tlsProven {
						t.Errorf("TLS state %d after a refused protected connection, want proven (%d)", got, tlsProven)
					}
				}
				if d := time.Since(t0); d > 8*time.Second {
					t.Errorf("later ReadFile took %v", d)
				}
				if n := srv.Count("AUTH"); n > 10 {
					t.Errorf("server saw %d AUTH commands, want a handful", n)
				}
			})
		})
	}
}
