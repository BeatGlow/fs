package smb

import (
	"bytes"
	"context"
	"errors"
	gofs "io/fs"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// stateRecorder collects the states the FS reports. Inside a synctest
// bubble, synctest.Wait lets the delivery goroutine finish before got is
// read.
type stateRecorder struct {
	mu     sync.Mutex
	states []fs.State
}

func (r *stateRecorder) add(s fs.State, _ error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = append(r.states, s)
}

func (r *stateRecorder) option() fs.OpenOption { return fs.WithStateFunc(r.add) }

// got waits for delivery and returns the states so far.
func (r *stateRecorder) got() string {
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	names := make([]string, len(r.states))
	for i, s := range r.states {
		names[i] = s.String()
	}
	return strings.Join(names, ",")
}

// reset forgets the states so far.
func (r *stateRecorder) reset() {
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = nil
}

func checkStates(t *testing.T, r *stateRecorder, want string) {
	t.Helper()
	if got := r.got(); got != want {
		t.Errorf("states = %s, want %s", got, want)
	}
}

// checkStatesNow is checkStates without the wait for delivery: Close and a
// failed Dial return only once the states are delivered.
func checkStatesNow(t *testing.T, r *stateRecorder, want string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	names := make([]string, len(r.states))
	for i, s := range r.states {
		names[i] = s.String()
	}
	if got := strings.Join(names, ","); got != want {
		t.Errorf("states = %s, want exactly %s", got, want)
	}
}

// TestStateCloseDeliversEverything reads the states right after Close, with
// no wait for delivery in between.
func TestStateCloseDeliversEverything(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var r stateRecorder
		f, _ := dialPipe(t, smbtest.Options{}, testTree(), "", r.option())
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		checkStatesNow(t, &r, "connecting,connected,closed")
	})
}

func TestStateOpenClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var r stateRecorder
		f, _ := dialPipe(t, smbtest.Options{}, testTree(), "", r.option())
		checkStates(t, &r, "connecting,connected")
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		checkStates(t, &r, "connecting,connected,closed")
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		checkStates(t, &r, "connecting,connected,closed")
	})
}

func TestStateOpenFails(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		do   func(t *testing.T, r *stateRecorder) error
		want string
	}{
		{
			name: "wrong password",
			do: func(t *testing.T, r *stateRecorder) error {
				_, dial := authPipeServer(t, nil)
				wrong := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
					return fs.Credentials{Username: "alice", Password: "wrong-password"}, nil
				})
				_, err := Dial(t.Context(), "smb://server/private", WithDialer(dial), fs.WithCredentials(wrong), r.option())
				return err
			},
			want: "connecting,auth-required,closed",
		},
		{
			name: "connection refused",
			do: func(t *testing.T, r *stateRecorder) error {
				refuse := func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
				_, err := Dial(t.Context(), "smb://server/share", WithDialer(refuse), r.option())
				return err
			},
			want: "connecting,unreachable,closed",
		},
		{
			name: "no such share",
			do: func(t *testing.T, r *stateRecorder) error {
				srv, dial := newPipeServer(t, smbtest.Options{Shares: map[string]gofs.FS{"share": testTree()}, Credits: 64})
				_ = srv
				_, err := Dial(t.Context(), "smb://server/nothere", WithDialer(dial), WithAllowUnsigned(), r.option())
				return err
			},
			want: "connecting,unreachable,closed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var r stateRecorder
				if err := tt.do(t, &r); err == nil {
					t.Fatal("Dial succeeded")
				}
				checkStatesNow(t, &r, tt.want)
			})
		})
	}
}

func TestStateReconnect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var r stateRecorder
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "", r.option())
		r.reset()
		srv.DropConnections()
		<-f.c.cur.conn.Done()
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		checkStates(t, &r, "reconnecting,connected")
		_ = f.Close()
		checkStates(t, &r, "reconnecting,connected,closed")
	})
}

func TestStateReconnectGivesUp(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query string
	}{
		{"retry timeout", "?retrytimeout=300ms"},
		{"disabled", "?retrytimeout=-1s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var r stateRecorder
				f, srv := dialPipe(t, smbtest.Options{}, testTree(), tt.query, r.option())
				r.reset()
				_ = srv.Close()
				<-f.c.cur.conn.Done()
				if _, err := f.Stat("hello.txt"); err == nil {
					t.Fatal("Stat succeeded")
				}
				want := "reconnecting,unreachable"
				if tt.name == "disabled" {
					want = "unreachable"
				}
				checkStates(t, &r, want)
				_ = f.Close()
				checkStates(t, &r, want+",closed")
			})
		})
	}
}

func TestStateReloginRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var r stateRecorder
		var refuse atomic.Bool
		srv, dial := authPipeServer(t, func(o *smbtest.Options) {
			o.Fail = func(req smbtest.Request) uint32 {
				if refuse.Load() && req.Command == smbtest.CommandSessionSetup && bytes.Contains(req.Raw, aliceName) {
					return smbtest.StatusLogonFailure
				}
				return 0
			}
		})
		creds := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
			return fs.Credentials{Username: "alice", Password: alicePassword}, nil
		})
		f, err := Dial(t.Context(), "smb://server/private", WithDialer(dial), fs.WithCredentials(creds), r.option())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		// The server refuses alice's saved credentials from now on.
		refuse.Store(true)
		r.reset()
		srv.DropConnections()
		<-f.c.cur.conn.Done()
		if _, err := f.Stat("hello.txt"); !errors.Is(err, ErrAuth) {
			t.Fatalf("Stat = %v, want ErrAuth", err)
		}
		checkStates(t, &r, "reconnecting,auth-required")
	})
}

func TestStatePing(t *testing.T) {
	t.Parallel()
	t.Run("ok", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var r stateRecorder
			f, _ := dialPipe(t, smbtest.Options{}, testTree(), "", r.option())
			r.reset()
			for _, ctx := range []context.Context{t.Context(), nil} {
				if err := f.Ping(ctx); err != nil { //nolint:staticcheck // nil means no cancellation
					t.Fatalf("Ping(%v) = %v", ctx, err)
				}
			}
			if err := fs.Ping(t.Context(), f); err != nil {
				t.Fatal(err)
			}
			checkStates(t, &r, "")
		})
	})
	t.Run("server stopped", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var r stateRecorder
			f, srv := dialPipe(t, smbtest.Options{}, testTree(), "?timeout=200ms", r.option())
			r.reset()
			_ = srv.Close()
			<-f.c.cur.conn.Done()
			start := time.Now()
			err := f.Ping(t.Context())
			if err == nil {
				t.Fatal("Ping succeeded")
			}
			if d := time.Since(start); d > 300*time.Millisecond {
				t.Errorf("Ping took %v, want at most the 200ms timeout", d)
			}
			var pe *gofs.PathError
			if !errors.As(err, &pe) || pe.Op != "ping" || pe.Path != "." {
				t.Errorf("Ping error %v is not a ping PathError for .", err)
			}
			got := r.got()
			if !strings.HasSuffix(got, "unreachable") {
				t.Errorf("states = %s, want to end in unreachable", got)
			}
		})
	})
	t.Run("recovers", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var r stateRecorder
			f, srv := dialPipe(t, smbtest.Options{}, testTree(), "", r.option())
			r.reset()
			srv.DropConnections()
			<-f.c.cur.conn.Done()
			if err := f.Ping(t.Context()); err != nil {
				t.Fatal(err)
			}
			checkStates(t, &r, "reconnecting,connected")
		})
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var r stateRecorder
			f, _ := dialPipe(t, smbtest.Options{}, testTree(), "", r.option())
			_ = f.Close()
			if err := f.Ping(t.Context()); !errors.Is(err, fs.ErrClosed) {
				t.Errorf("Ping on a closed FS = %v, want ErrClosed", err)
			}
			checkStates(t, &r, "connecting,connected,closed")
		})
	})
}

// TestStateSharedBySub checks that a Sub view reports through the same
// reporter: closing the view closes the FS once.
func TestStateSharedBySub(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var r stateRecorder
		f, _ := dialPipe(t, smbtest.Options{}, testTree(), "", r.option())
		sub, err := f.Sub("dir")
		if err != nil {
			t.Fatal(err)
		}
		_ = sub.(*FS).Close()
		_ = f.Close()
		checkStates(t, &r, "connecting,connected,closed")
	})
}

// TestStateNone checks that an FS opened without a state function has no
// reporter and that Ping still works.
func TestStateNone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := dialPipe(t, smbtest.Options{}, testTree(), "")
		if f.c.state != nil {
			t.Error("reporter set without WithStateFunc")
		}
		if err := f.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}
