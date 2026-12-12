package ftp

import (
	"context"
	"errors"
	gofs "io/fs"
	"net"
	"net/url"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// stateRecorder collects the states reported to fs.WithStateFunc.
type stateRecorder struct {
	mu     sync.Mutex
	states []fs.State
	errs   []error
	ch     chan struct{}
}

func newStateRecorder() *stateRecorder {
	return &stateRecorder{ch: make(chan struct{}, 64)}
}

func (r *stateRecorder) record(s fs.State, err error) {
	r.mu.Lock()
	r.states = append(r.states, s)
	r.errs = append(r.errs, err)
	r.mu.Unlock()
	r.ch <- struct{}{}
}

func (r *stateRecorder) option() fs.OpenOption { return fs.WithStateFunc(r.record) }

func (r *stateRecorder) snapshot() []fs.State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.states)
}

// await waits until the recorder holds at least len(want) states and fails
// unless the first ones are want.
func (r *stateRecorder) await(t *testing.T, want ...fs.State) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for len(r.snapshot()) < len(want) {
		select {
		case <-r.ch:
		case <-deadline:
			t.Fatalf("states = %v, want %v", r.snapshot(), want)
		}
	}
	if got := r.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("states = %v, want %v", got, want)
	}
}

// settled fails when the states are not exactly want after a short wait for
// anything further.
func (r *stateRecorder) settled(t *testing.T, want ...fs.State) {
	t.Helper()
	r.await(t, want...)
	time.Sleep(50 * time.Millisecond)
	if got := r.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("states = %v, want exactly %v", got, want)
	}
}

// exactly fails unless the states so far are exactly want. It does not wait:
// use it after a call that returns only once the states are delivered, such
// as Close or a failed Dial.
func (r *stateRecorder) exactly(t *testing.T, want ...fs.State) {
	t.Helper()
	if got := r.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("states = %v, want exactly %v", got, want)
	}
}

func TestStateOpenAndClose(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	rec := newStateRecorder()
	f := dialTo(t, srv, "/", rec.option())
	rec.await(t, fs.StateConnecting, fs.StateConnected)
	if err := f.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat("nope"); err == nil {
		t.Fatal("Stat(nope) succeeded")
	}
	rec.settled(t, fs.StateConnecting, fs.StateConnected)
	_ = f.Close()
	_ = f.Close()
	rec.exactly(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
}

// TestStateCloseDeliversEverything reads the states right after Close, with
// no wait: Close returns only once StateClosed has been delivered.
func TestStateCloseDeliversEverything(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	rec := newStateRecorder()
	f := dialTo(t, srv, "/", rec.option())
	_ = f.Close()
	rec.exactly(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
}

func TestStateFailedOpen(t *testing.T) {
	t.Parallel()
	users := start(t, testTree(), &ftptest.Options{Users: map[string]string{"alice": "secret"}})
	tlsSrv := start(t, testTree(), &ftptest.Options{TLS: ftptest.TLSExplicit})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	wrong := url.URL{Scheme: "ftp", User: url.UserPassword("alice", "wrong"), Host: users.Addr, Path: "/", RawQuery: "tls=none"}

	tests := []struct {
		name string
		url  string
		want fs.State
		is   error
	}{
		{"wrong password", wrong.String(), fs.StateAuthRequired, fs.ErrAuth},
		{"untrusted certificate", urlFor(tlsSrv, "ftp", "/", "tls=explicit"), fs.StateTrustRequired, fs.ErrUntrusted},
		{"closed port", (&url.URL{Scheme: "ftp", Host: closedAddr, Path: "/"}).String(), fs.StateUnreachable, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := newStateRecorder()
			f, err := Dial(context.Background(), tt.url, rec.option())
			if err == nil {
				_ = f.Close()
				t.Fatal("Dial succeeded")
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Fatalf("err = %v, want %v", err, tt.is)
			}
			rec.exactly(t, fs.StateConnecting, tt.want, fs.StateClosed)
		})
	}
}

func TestStateReconnect(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	rec := newStateRecorder()
	f := dialTo(t, srv, "/", rec.option())
	rec.await(t, fs.StateConnecting, fs.StateConnected)
	srv.DropAll()
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatal(err)
	}
	rec.settled(t, fs.StateConnecting, fs.StateConnected, fs.StateReconnecting, fs.StateConnected)
	rec.mu.Lock()
	cause := rec.errs[2]
	rec.mu.Unlock()
	if cause == nil {
		t.Error("Reconnecting carries no cause")
	}
}

func TestStateExtraConnectionIsNotReconnect(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	rec := newStateRecorder()
	f := dialTo(t, srv, "/", rec.option(), WithMaxConns(4))
	rec.await(t, fs.StateConnecting, fs.StateConnected)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := f.ReadFile("medium.bin"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	rec.settled(t, fs.StateConnecting, fs.StateConnected)
}

func TestStateReconnectGivesUp(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		retry time.Duration
		want  []fs.State
	}{
		{"retry timeout runs out", 300 * time.Millisecond,
			[]fs.State{fs.StateConnecting, fs.StateConnected, fs.StateReconnecting, fs.StateUnreachable}},
		{"reconnecting disabled", -1,
			[]fs.State{fs.StateConnecting, fs.StateConnected, fs.StateUnreachable}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), nil)
			rec := newStateRecorder()
			f := dialTo(t, srv, "/", rec.option(), WithTimeouts(0, 0, 0, tt.retry))
			rec.await(t, fs.StateConnecting, fs.StateConnected)
			srv.Close() // drops the idle connection and refuses new ones
			if _, err := f.Stat("hello.txt"); err == nil {
				t.Fatal("Stat succeeded with the server gone")
			}
			rec.settled(t, tt.want...)
			_ = f.Close()
			rec.settled(t, append(slices.Clone(tt.want), fs.StateClosed)...)
		})
	}
}

func TestStateReconnectRefusedLogin(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{Users: map[string]string{"alice": "secret"}})
	u := url.URL{Scheme: "ftp", User: url.UserPassword("alice", "secret"), Host: srv.Addr, Path: "/", RawQuery: "tls=none"}
	rec := newStateRecorder()
	f := dialURL(t, u.String(), rec.option(), WithMaxConns(1))
	rec.await(t, fs.StateConnecting, fs.StateConnected)
	srv.DropAll()
	f.c.pass = "changed" // the server now refuses the cached password
	if _, err := f.Stat("hello.txt"); err == nil {
		t.Fatal("Stat succeeded with a refused re-login")
	}
	rec.settled(t, fs.StateConnecting, fs.StateConnected, fs.StateReconnecting, fs.StateAuthRequired)
}

func TestPing(t *testing.T) {
	t.Parallel()
	t.Run("ok", func(t *testing.T) {
		t.Parallel()
		srv := start(t, testTree(), nil)
		f := dialTo(t, srv, "/")
		if err := f.Ping(nil); err != nil { //nolint:staticcheck // nil means no cancellation
			t.Fatal(err)
		}
		if srv.Count("NOOP") == 0 {
			t.Error("Ping sent no NOOP")
		}
	})
	t.Run("server stopped", func(t *testing.T) {
		t.Parallel()
		srv := start(t, testTree(), nil)
		rec := newStateRecorder()
		f := dialTo(t, srv, "/", rec.option(), WithTimeouts(0, 300*time.Millisecond, 0, 300*time.Millisecond))
		rec.await(t, fs.StateConnecting, fs.StateConnected)
		srv.Close()
		begin := time.Now()
		err := f.Ping(context.Background())
		if err == nil {
			t.Fatal("Ping succeeded with the server gone")
		}
		if d := time.Since(begin); d > 3*time.Second {
			t.Fatalf("Ping took %v, CallTimeout is 300ms", d)
		}
		var pe *gofs.PathError
		if !errors.As(err, &pe) || pe.Op != "ping" || pe.Path != "." {
			t.Fatalf("err = %v, want a PathError for ping .", err)
		}
		rec.settled(t, fs.StateConnecting, fs.StateConnected, fs.StateReconnecting, fs.StateUnreachable)
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		srv := start(t, testTree(), nil)
		rec := newStateRecorder()
		f := dialTo(t, srv, "/", rec.option())
		_ = f.Close()
		err := f.Ping(nil) //nolint:staticcheck // nil means no cancellation
		if !errors.Is(err, gofs.ErrClosed) {
			t.Fatalf("Ping on a closed FS = %v, want ErrClosed", err)
		}
		var pe *gofs.PathError
		if !errors.As(err, &pe) || pe.Op != "ping" || pe.Path != "." {
			t.Fatalf("err = %v, want a PathError for ping .", err)
		}
		rec.settled(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
	})
}

func TestStateSubSharesState(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	rec := newStateRecorder()
	f := dialTo(t, srv, "/", rec.option())
	g, err := f.Sub("music")
	if err != nil {
		t.Fatal(err)
	}
	sub := g.(*FS) //nolint:forcetypeassert,errcheck // Sub returns *FS
	srv.DropAll()
	if err := sub.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []fs.State{fs.StateConnecting, fs.StateConnected, fs.StateReconnecting, fs.StateConnected}
	rec.settled(t, want...)
	_ = sub.Close() // a view: nothing happens
	rec.settled(t, want...)
	_ = f.Close()
	rec.settled(t, append(slices.Clone(want), fs.StateClosed)...)
}

func TestSynctestStateNoLeaksAfterClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, dial := memStart(t, testTree(), nil)
		var (
			mu     sync.Mutex
			states []fs.State
		)
		f, err := Dial(context.Background(), urlFor(srv, "ftp", "/", ""), dial,
			fs.WithStateFunc(func(s fs.State, _ error) {
				mu.Lock()
				states = append(states, s)
				mu.Unlock()
			}))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Ping(context.Background()); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		want := []fs.State{fs.StateConnecting, fs.StateConnected, fs.StateClosed}
		if !slices.Equal(states, want) {
			t.Fatalf("states = %v, want %v", states, want)
		}
		// The bubble ends only when every goroutine has exited, the state
		// delivery goroutine included.
	})
}
