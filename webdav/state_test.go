package webdav

import (
	"context"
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
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

func TestStateOpenAndClose(t *testing.T) {
	t.Parallel()
	rec := statetest.NewRecorder()
	f, _ := fakeFS(t, nil, nil, rec.Option())
	rec.Await(t, fs.StateConnecting, fs.StateConnected)
	if err := f.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	sub, err := f.Sub("music")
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
	basic := davtest.NewServer(t, fakeTree(), &davtest.Options{Auth: davtest.AuthBasic, Prefix: "/dav"})
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(tlsSrv.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	wrong := fs.StaticCredentials(fs.Credentials{Username: "user", Password: "wrong"})

	tests := []struct {
		name  string
		url   string
		opts  []fs.OpenOption
		want  fs.State
		class fs.Class
	}{
		{"wrong password", basic.URL(), []fs.OpenOption{WithInsecureAuth(), fs.WithCredentials(wrong)}, fs.StateAuthRequired, fs.ClassAuth},
		{"untrusted certificate", tlsSrv.URL + "/dav/", nil, fs.StateTrustRequired, fs.ClassTrust},
		{"closed port", "http://" + closedAddr + "/dav/", nil, fs.StateUnreachable, fs.ClassUnreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := statetest.NewRecorder()
			f, err := Dial(t.Context(), tt.url, append(tt.opts, rec.Option(), WithRetryTimeout(-1))...)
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
	fl := &statetest.Flaky{}
	rec := statetest.NewRecorder()
	f, _ := fakeFS(t, nil, nil, rec.Option(), WithTransport(fl), WithRetryTimeout(-1))
	rec.Settled(t, fs.StateConnecting, fs.StateConnected)

	if _, err := f.Stat("missing.txt"); !errors.Is(err, gofs.ErrNotExist) {
		t.Fatalf("Stat: %v", err)
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected)

	fl.Down.Store(true)
	if _, err := f.ReadFile("a.txt"); err == nil {
		t.Fatal("ReadFile on a stopped server succeeded")
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected, fs.StateUnreachable)

	fl.Down.Store(false)
	if b, err := f.ReadFile("a.txt"); err != nil || string(b) != "0123456789" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected, fs.StateUnreachable, fs.StateConnected)
}

func TestPing(t *testing.T) {
	t.Parallel()

	t.Run("ok sends OPTIONS", func(t *testing.T) {
		t.Parallel()
		rec := statetest.NewRecorder()
		f, srv := fakeFS(t, nil, nil, rec.Option())
		before := srv.Stats().Methods[http.MethodOptions]
		//nolint:staticcheck // a nil context is valid
		if err := f.Ping(nil); err != nil {
			t.Fatal(err)
		}
		if got := srv.Stats().Methods[http.MethodOptions] - before; got != 1 {
			t.Errorf("%d OPTIONS requests, want 1", got)
		}
		rec.Settled(t, fs.StateConnecting, fs.StateConnected)
	})

	t.Run("server stops", func(t *testing.T) {
		t.Parallel()
		fl := &statetest.Flaky{}
		rec := statetest.NewRecorder()
		f, _ := fakeFS(t, nil, nil, rec.Option(), WithTransport(fl), WithRetryTimeout(-1), WithTimeouts(0, 0, 200*time.Millisecond, 0))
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

	t.Run("any status answers", func(t *testing.T) {
		t.Parallel()
		f, srv := fakeFS(t, nil, nil)
		srv.Faults().Status(http.StatusMethodNotAllowed, 1)
		if err := f.Ping(t.Context()); err != nil {
			t.Fatalf("405 is an answer: %v", err)
		}
	})

	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f, _ := fakeFS(t, nil, nil)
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
		f, _ := fakeFSMem(t, nil, nil, rec.Option())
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
	rec := statetest.NewRecorder()
	f, _ := fakeFS(t, nil, nil, rec.Option())
	_ = f.Close()
	rec.Exactly(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
}
