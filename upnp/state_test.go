package upnp

import (
	"errors"
	gofs "io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx/statetest"
)

func TestStateOpenAndClose(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	rec := statetest.NewRecorder()
	f := dialT(t, s, rec.Option())
	rec.Await(t, fs.StateConnecting, fs.StateConnected)
	if err := f.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	sub, err := f.Sub("Music")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gofs.ReadDir(sub, "."); err != nil {
		t.Fatal(err)
	}
	_ = sub.(*FS).Close() // a view shares the state and does not close it
	rec.Settled(t, fs.StateConnecting, fs.StateConnected)
	_ = f.Close()
	_ = f.Close()
	rec.Exactly(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
}

func TestStateFailedOpen(t *testing.T) {
	t.Parallel()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(tlsSrv.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	tests := []struct {
		name  string
		url   string
		want  fs.State
		class fs.Class
	}{
		{"untrusted certificate", tlsSrv.URL + "/rootDesc.xml", fs.StateTrustRequired, fs.ClassTrust},
		{"closed port", "http://" + closedAddr + "/rootDesc.xml", fs.StateUnreachable, fs.ClassUnreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := statetest.NewRecorder()
			f, err := Dial(t.Context(), tt.url, rec.Option())
			if err == nil {
				_ = f.Close()
				t.Fatal("Dial succeeded")
			}
			if got := fs.Classify(err); got != tt.class {
				t.Fatalf("class of %v = %v, want %v", err, got, tt.class)
			}
			rec.Exactly(t, fs.StateConnecting, tt.want, fs.StateClosed)
		})
	}
}

func TestStateRequestsAfterOpen(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	fl := &statetest.Flaky{}
	rec := statetest.NewRecorder()
	f := dialT(t, s, rec.Option(), WithTransport(fl))
	rec.Settled(t, fs.StateConnecting, fs.StateConnected)

	fl.Down.Store(true)
	if _, err := f.ReadDir(album); err == nil {
		t.Fatal("ReadDir on a stopped server succeeded")
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected, fs.StateUnreachable)

	fl.Down.Store(false)
	if _, err := f.ReadDir(album); err != nil {
		t.Fatal(err)
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected, fs.StateUnreachable, fs.StateConnected)
}

func TestPing(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())

	t.Run("ok", func(t *testing.T) {
		t.Parallel()
		rec := statetest.NewRecorder()
		f := dialT(t, s, rec.Option())
		browses := s.Browses()
		//nolint:staticcheck // a nil context is valid
		if err := f.Ping(nil); err != nil {
			t.Fatal(err)
		}
		if s.Browses() != browses {
			t.Error("Ping made a Browse call")
		}
		rec.Settled(t, fs.StateConnecting, fs.StateConnected)
	})

	t.Run("server stops", func(t *testing.T) {
		t.Parallel()
		fl := &statetest.Flaky{}
		rec := statetest.NewRecorder()
		f := dialT(t, s, rec.Option(), WithTransport(fl), WithTimeouts(0, 200*time.Millisecond, 0))
		fl.Hang.Store(true)
		start := time.Now()
		err := f.Ping(t.Context())
		var pe *fs.PathError
		if !errors.As(err, &pe) || pe.Op != "ping" || pe.Path != "." {
			t.Fatalf("err = %v, want a ping PathError", err)
		}
		if fs.Classify(err) != fs.ClassTimeout {
			t.Errorf("class = %v, want timeout", fs.Classify(err))
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("Ping took %v", d)
		}
		rec.Await(t, fs.StateConnecting, fs.StateConnected, fs.StateUnreachable)
		fl.Hang.Store(false)
		if err := f.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
		rec.Settled(t, fs.StateConnecting, fs.StateConnected, fs.StateUnreachable, fs.StateConnected)
	})

	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f := dialT(t, s)
		_ = f.Close()
		if err := f.Ping(t.Context()); !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("err = %v, want ErrClosed", err)
		}
	})
}

// TestStateNoLeak runs in a bubble, which fails when the file system leaves
// a goroutine behind, the delivery goroutine of the state reporter included.
func TestStateNoLeak(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rec := statetest.NewRecorder()
		_, f := dialMem(t, library(), rec.Option())
		if err := f.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		synctest.Wait()
		if got := rec.Snapshot(); len(got) != 3 || got[2] != fs.StateClosed {
			t.Errorf("states = %v", got)
		}
	})
}

// TestStateCloseDeliversEverything reads the states right after Close, with
// no wait: Close returns only once StateClosed has been delivered.
func TestStateCloseDeliversEverything(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	rec := statetest.NewRecorder()
	f := dialT(t, s, rec.Option())
	_ = f.Close()
	rec.Exactly(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
}
