package nfs

import (
	"context"
	"errors"
	gofs "io/fs"
	"net"
	"runtime"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
)

const stateWait = 10 * time.Second

// stateRecorder collects the states a file system reports.
type stateRecorder struct{ ch chan fs.State }

func newStateRecorder() *stateRecorder { return &stateRecorder{ch: make(chan fs.State, 64)} }

func (r *stateRecorder) reporter() *statex.Reporter {
	return statex.New(func(s fs.State, _ error) { r.ch <- s })
}

// expect waits for exactly the states want, in order.
func (r *stateRecorder) expect(t *testing.T, want ...fs.State) {
	t.Helper()
	var got []fs.State
	for len(got) < len(want) {
		select {
		case s := <-r.ch:
			got = append(got, s)
		case <-time.After(stateWait):
			t.Fatalf("states = %v, want %v (timed out)", got, want)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("states = %v, want %v", got, want)
	}
}

// exactly fails unless the states delivered so far are exactly want. It does
// not wait: use it after a call that returns only once the states are
// delivered, such as Close or a failed dial.
func (r *stateRecorder) exactly(t *testing.T, want ...fs.State) {
	t.Helper()
	var got []fs.State
	for {
		select {
		case s := <-r.ch:
			got = append(got, s)
			continue
		default:
		}
		break
	}
	if !slices.Equal(got, want) {
		t.Fatalf("states = %v, want exactly %v", got, want)
	}
}

// quiet fails when another state arrives within a short time.
func (r *stateRecorder) quiet(t *testing.T) {
	t.Helper()
	select {
	case s := <-r.ch:
		t.Fatalf("unexpected state %v", s)
	case <-time.After(100 * time.Millisecond):
	}
}

func stateTree() fstest.MapFS {
	return fstest.MapFS{"hello.txt": {Data: []byte("hello, world\n")}}
}

// stateVersions are the protocol versions every state test runs against.
var stateVersions = []string{"3", "4.0", "4.1", "4.2"}

// stateOptions returns options for version with short timeouts, reporting to r.
func stateOptions(srv *nfstest.Server, version string, r *stateRecorder) Options {
	return Options{
		Versions:     []string{version},
		CallTimeout:  time.Second,
		RetryTimeout: 300 * time.Millisecond,
		portmapAddr:  srv.Addr(),
		state:        r.reporter(),
	}
}

func stateServer(t *testing.T, f *nfstest.Faults) *nfstest.Server {
	t.Helper()
	return nfstest.NewServer(t, stateTree(), &nfstest.Options{V3: true, Faults: f})
}

func TestStateOpenAndClose(t *testing.T) {
	t.Parallel()
	for _, v := range stateVersions {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			rec := newStateRecorder()
			srv := stateServer(t, nil)
			o := stateOptions(srv, v, rec)
			f, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
			if err != nil {
				t.Fatal(err)
			}
			rec.expect(t, fs.StateConnecting, fs.StateConnected)
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			rec.expect(t, fs.StateClosed)
			rec.quiet(t)
		})
	}
}

// TestStateCloseDeliversEverything reads the states right after Close, with
// no wait: Close returns only once StateClosed has been delivered.
func TestStateCloseDeliversEverything(t *testing.T) {
	t.Parallel()
	for _, v := range stateVersions {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			rec := newStateRecorder()
			srv := stateServer(t, nil)
			o := stateOptions(srv, v, rec)
			f, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
			if err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			rec.exactly(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
		})
	}
}

func TestStateOpenFails(t *testing.T) {
	t.Parallel()
	closedAddr := func(t *testing.T) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	for _, v := range []string{"4.0", "4.1", "3"} {
		t.Run(v+" closed port", func(t *testing.T) {
			t.Parallel()
			rec := newStateRecorder()
			o := Options{Versions: []string{v}, DialTimeout: time.Second, portmapAddr: closedAddr(t), state: rec.reporter()}
			if _, err := dialOptions(t.Context(), closedAddr(t), "/export", &o); err == nil {
				t.Fatal("dial succeeded")
			}
			rec.exactly(t, fs.StateConnecting, fs.StateUnreachable, fs.StateClosed)
		})
	}
	t.Run("missing export is unreachable, not connected", func(t *testing.T) {
		t.Parallel()
		rec := newStateRecorder()
		f := new(nfstest.Faults)
		f.FailOp(nfs4.OP_LOOKUP, nfs4.NFS4ERR_NOENT, 1)
		srv := stateServer(t, f)
		o := stateOptions(srv, "4.1", rec)
		_, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
		if !errors.Is(err, gofs.ErrNotExist) {
			t.Fatalf("err = %v, want not-exist", err)
		}
		rec.exactly(t, fs.StateConnecting, fs.StateUnreachable, fs.StateClosed)
	})
}

func TestStateReconnect(t *testing.T) {
	t.Parallel()
	for _, v := range stateVersions {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			rec := newStateRecorder()
			faults := new(nfstest.Faults)
			srv := stateServer(t, faults)
			o := stateOptions(srv, v, rec)
			f, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close() //nolint:errcheck // test
			rec.expect(t, fs.StateConnecting, fs.StateConnected)
			faults.DropAfter(0) // the next call is cut off
			if _, err := f.ReadFile("hello.txt"); err != nil {
				t.Fatal(err)
			}
			rec.expect(t, fs.StateReconnecting, fs.StateConnected)
			_ = f.Close()
			rec.expect(t, fs.StateClosed)
		})
	}
}

func TestStatePing(t *testing.T) {
	t.Parallel()
	for _, v := range stateVersions {
		t.Run(v+" ok", func(t *testing.T) {
			t.Parallel()
			rec := newStateRecorder()
			srv := stateServer(t, nil)
			o := stateOptions(srv, v, rec)
			f, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
			if err != nil {
				t.Fatal(err)
			}
			rec.expect(t, fs.StateConnecting, fs.StateConnected)
			if err := f.Ping(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := f.Ping(nil); err != nil { //nolint:staticcheck // nil ctx is valid
				t.Fatal(err)
			}
			rec.quiet(t)
			_ = f.Close()
			rec.expect(t, fs.StateClosed)
		})
		t.Run(v+" server stopped", func(t *testing.T) {
			t.Parallel()
			rec := newStateRecorder()
			srv := stateServer(t, nil)
			o := stateOptions(srv, v, rec)
			f, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close() //nolint:errcheck // test
			rec.expect(t, fs.StateConnecting, fs.StateConnected)
			if err := srv.Close(); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			err = f.Ping(t.Context())
			if err == nil {
				t.Fatal("Ping succeeded after the server stopped")
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("Ping took %v", d)
			}
			var pe *gofs.PathError
			if !errors.As(err, &pe) || pe.Op != "ping" || pe.Path != "." {
				t.Errorf("err = %v, want a *PathError for ping of .", err)
			}
			rec.expect(t, fs.StateReconnecting, fs.StateUnreachable)
			// A later call dials again, and gives up again.
			if err := f.Ping(t.Context()); err == nil {
				t.Fatal("second Ping succeeded")
			}
			rec.expect(t, fs.StateReconnecting, fs.StateUnreachable)
			rec.quiet(t)
		})
		t.Run(v+" closed", func(t *testing.T) {
			t.Parallel()
			srv := stateServer(t, nil)
			o := stateOptions(srv, v, newStateRecorder())
			f, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
			if err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			if err := f.Ping(t.Context()); !errors.Is(err, gofs.ErrClosed) {
				t.Errorf("Ping = %v, want ErrClosed", err)
			}
		})
	}
}

func TestStateCallerContextEndsReconnect(t *testing.T) {
	t.Parallel()
	rec := newStateRecorder()
	srv := stateServer(t, nil)
	o := stateOptions(srv, "4.0", rec)
	o.RetryTimeout = time.Minute
	f, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	rec.expect(t, fs.StateConnecting, fs.StateConnected)
	_ = srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := f.Ping(ctx); err == nil {
		t.Fatal("Ping succeeded")
	}
	rec.expect(t, fs.StateReconnecting) // the caller's deadline gives nothing more
	rec.quiet(t)
}

// TestStateNoGoroutineAfterClose runs alone, not in parallel, so that the
// goroutine count only reflects this test.
func TestStateNoGoroutineAfterClose(t *testing.T) {
	for _, v := range stateVersions {
		rec := newStateRecorder()
		srv := stateServer(t, nil)
		o := stateOptions(srv, v, rec)
		before := runtime.NumGoroutine()
		f, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Ping(nil) //nolint:staticcheck // nil ctx is valid
		_ = f.Close()
		rec.expect(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
		deadline := time.Now().Add(stateWait)
		for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if n := runtime.NumGoroutine(); n > before {
			t.Errorf("version %s: %d goroutines after Close, %d before Dial", v, n, before)
		}
	}
}
