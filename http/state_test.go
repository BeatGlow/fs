package http_test

import (
	"context"
	"errors"
	gofs "io/fs"
	"net"
	gohttp "net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
	"github.com/BeatGlow/fs/internal/httpx/statetest"
	"github.com/BeatGlow/fs/internal/memnet"
)

func TestStateOpenAndClose(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	rec := statetest.NewRecorder()
	f, err := http.Dial(t.Context(), srv.URL+"/", rec.Option())
	if err != nil {
		t.Fatal(err)
	}
	rec.Await(t, fs.StateConnecting, fs.StateConnected)
	if err := f.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	sub, err := f.Sub("docs")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gofs.ReadDir(sub, "."); err != nil {
		t.Fatal(err)
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected)
	// A view shares the state and does not close it.
	_ = sub.(*http.FS).Close()
	rec.Settled(t, fs.StateConnecting, fs.StateConnected)
	_ = f.Close()
	_ = f.Close()
	rec.Exactly(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
}

func TestStateFailedOpen(t *testing.T) {
	t.Parallel()
	basic := idxtest.New(tree(), idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
		if u, p, ok := r.BasicAuth(); !ok || u != "test" || p != "secret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="files"`)
			gohttp.Error(w, "auth", gohttp.StatusUnauthorized)
			return true
		}
		return false
	}})
	t.Cleanup(basic.Close)
	tlsSrv := idxtest.NewTLS(tree(), idxtest.Options{})
	t.Cleanup(tlsSrv.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	wrong := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Username: "test", Password: "wrong"}, nil
	})

	tests := []struct {
		name  string
		url   string
		opts  []fs.OpenOption
		want  fs.State
		class fs.Class
	}{
		{"wrong password", basic.URL + "/", []fs.OpenOption{http.WithInsecureAuth(), fs.WithCredentials(wrong)}, fs.StateAuthRequired, fs.ClassAuth},
		{"untrusted certificate", tlsSrv.URL + "/", nil, fs.StateTrustRequired, fs.ClassTrust},
		{"closed port", "http://" + closedAddr + "/", nil, fs.StateUnreachable, fs.ClassUnreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := statetest.NewRecorder()
			opts := append(slices.Clone(tt.opts), rec.Option(), http.WithRetryTimeout(-1))
			f, err := http.Dial(t.Context(), tt.url, opts...)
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
	srv := idxtest.New(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	fl := &statetest.Flaky{}
	rec := statetest.NewRecorder()
	f, err := http.Dial(t.Context(), srv.URL+"/", rec.Option(), http.WithTransport(fl), http.WithRetryTimeout(-1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	rec.Settled(t, fs.StateConnecting, fs.StateConnected)

	// An answer of any status, a 404 included, is a connected server.
	if _, err := f.Stat("missing.txt"); !errors.Is(err, gofs.ErrNotExist) {
		t.Fatalf("Stat: %v", err)
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected)

	fl.Down.Store(true)
	if _, err := f.ReadFile("a b.txt"); err == nil {
		t.Fatal("ReadFile on a stopped server succeeded")
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected, fs.StateUnreachable)

	fl.Down.Store(false)
	if b, err := f.ReadFile("a b.txt"); err != nil || string(b) != "twelve bytes" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	rec.Settled(t, fs.StateConnecting, fs.StateConnected, fs.StateUnreachable, fs.StateConnected)
}

func TestPing(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)

	t.Run("ok sends HEAD", func(t *testing.T) {
		t.Parallel()
		rec := statetest.NewRecorder()
		f, err := http.Dial(t.Context(), srv.URL+"/", rec.Option())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		before := srv.Count("HEAD")
		//nolint:staticcheck // a nil context is valid
		if err := f.Ping(nil); err != nil {
			t.Fatal(err)
		}
		if got := srv.Count("HEAD") - before; got != 1 {
			t.Errorf("%d HEAD requests, want 1", got)
		}
		rec.Settled(t, fs.StateConnecting, fs.StateConnected)
	})

	t.Run("server stops", func(t *testing.T) {
		t.Parallel()
		fl := &statetest.Flaky{}
		rec := statetest.NewRecorder()
		f, err := http.Dial(t.Context(), srv.URL+"/", rec.Option(), http.WithTransport(fl), http.WithRetryTimeout(-1),
			http.WithTimeouts(0, 0, 200*time.Millisecond, 0))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		fl.Hang.Store(true)
		start := time.Now()
		err = f.Ping(t.Context())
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

	t.Run("cancelled", func(t *testing.T) {
		t.Parallel()
		rec := statetest.NewRecorder()
		f, err := http.Dial(t.Context(), srv.URL+"/", rec.Option())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := f.Ping(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		rec.Settled(t, fs.StateConnecting, fs.StateConnected)
	})

	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f, err := http.Dial(t.Context(), srv.URL+"/")
		if err != nil {
			t.Fatal(err)
		}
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
		ln := memnet.NewListener()
		srv := idxtest.New(tree(), idxtest.Options{Listener: ln})
		t.Cleanup(srv.Close)
		rec := statetest.NewRecorder()
		f, err := http.Dial(t.Context(), srv.URL+"/", rec.Option(), http.WithTransport(ln.Transport()))
		if err != nil {
			t.Fatal(err)
		}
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
	srv := idxtest.New(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	rec := statetest.NewRecorder()
	f, err := http.Dial(t.Context(), srv.URL+"/", rec.Option())
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	rec.Exactly(t, fs.StateConnecting, fs.StateConnected, fs.StateClosed)
}
