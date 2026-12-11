package v3

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// failFirst makes the first n GETATTR calls from now on answer with st.
func failFirst(fk *fakeServer, n int32, st nfs3.Nfsstat3) *atomic.Int32 {
	def := fk.handlerFor(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR)
	var calls atomic.Int32
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func(args []byte) reply {
		if calls.Add(1) <= n {
			return fail(fk.t, nfs3.NFSPROC3_GETATTR, st)
		}
		return def(args)
	})
	return &calls
}

func TestJukeboxRetry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		fk.sample()
		var logs syncBuffer
		c := dialClient(t, fk, func(cfg *proto.Config) {
			cfg.Logger = logx.New(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
		})
		calls := failFirst(fk, 3, nfs3.NFS3ERR_JUKEBOX)
		start := time.Now()
		attr, err := c.GetAttr(t.Context(), fk.mountFH)
		if err != nil || attr.Type != proto.TypeDir {
			t.Fatalf("GetAttr() = %+v, %v, want the root after three JUKEBOX answers", attr, err)
		}
		if got := calls.Load(); got != 4 {
			t.Errorf("GETATTR calls = %d, want 4", got)
		}
		// The waits are jittered between half of 50ms, 100ms and 200ms and
		// the full values.
		if got := time.Since(start); got < 175*time.Millisecond || got > 350*time.Millisecond {
			t.Errorf("GetAttr() took %v, want between 175ms and 350ms of backoff", got)
		}
		if got := strings.Count(logs.String(), "retrying after NFS3ERR_JUKEBOX"); got != 3 {
			t.Errorf("retry debug lines = %d, want 3", got)
		}
	})
}

func TestJukeboxTimeout(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		retry     time.Duration
		wantCalls func(int32) bool
	}{
		{name: "retries until the budget ends", retry: time.Second, wantCalls: func(n int32) bool { return n > 3 }},
		{name: "no budget no retry", retry: 0, wantCalls: func(n int32) bool { return n == 1 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				fk := newFake(t)
				fk.sample()
				c := dialClient(t, fk, func(cfg *proto.Config) { cfg.RetryTimeout = tc.retry })
				calls := failFirst(fk, 1<<30, nfs3.NFS3ERR_JUKEBOX)
				start := time.Now()
				_, err := c.GetAttr(t.Context(), fk.mountFH)
				var se *proto.StatusError
				if !errors.As(err, &se) || se.Status != 10008 || se.Text != "NFS3ERR_JUKEBOX" || se.Op != "GETATTR" {
					t.Fatalf("GetAttr() = %v, want a GETATTR JUKEBOX status error", err)
				}
				if !tc.wantCalls(calls.Load()) {
					t.Errorf("GETATTR calls = %d", calls.Load())
				}
				if got := time.Since(start); got > tc.retry {
					t.Errorf("GetAttr() took %v, want at most the retry budget %v", got, tc.retry)
				}
			})
		})
	}
}

func TestJukeboxCancelledDuringWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		fk.sample()
		c := dialClient(t, fk, func(cfg *proto.Config) { cfg.RetryTimeout = time.Hour })
		failFirst(fk, 1<<30, nfs3.NFS3ERR_JUKEBOX)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err := c.GetAttr(ctx, fk.mountFH)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("GetAttr() = %v, want %v", err, context.DeadlineExceeded)
		}
	})
}

func TestJukeboxEndedByClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		fk.sample()
		c := dialClient(t, fk, func(cfg *proto.Config) { cfg.RetryTimeout = time.Hour })
		calls := failFirst(fk, 1<<30, nfs3.NFS3ERR_JUKEBOX)
		errc := make(chan error, 1)
		go func() {
			_, err := c.GetAttr(t.Context(), fk.mountFH)
			errc <- err
		}()
		for calls.Load() < 2 {
			time.Sleep(10 * time.Millisecond)
		}
		_ = c.Close(t.Context())
		if err := <-errc; !errors.Is(err, sunrpc.ErrClosed) {
			t.Errorf("GetAttr() = %v, want %v", err, sunrpc.ErrClosed)
		}
	})
}

func TestReconnect(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	var logs syncBuffer
	c := dialClient(t, fk, func(cfg *proto.Config) {
		cfg.Logger = logx.New(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	})
	if got := fk.nfsConnections(); got != 1 {
		t.Fatalf("NFS connections after Dial = %d, want 1", got)
	}
	// The server drops the connection instead of answering once, then
	// behaves.
	def := fk.handlerFor(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR)
	var dropped atomic.Bool
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func(args []byte) reply {
		if dropped.CompareAndSwap(false, true) {
			return reply{drop: true}
		}
		return def(args)
	})
	attr, err := c.GetAttr(t.Context(), fk.mountFH)
	if err != nil || attr.Type != proto.TypeDir {
		t.Fatalf("GetAttr() = %+v, %v, want the root after a reconnect", attr, err)
	}
	if got := fk.nfsConnections(); got != 2 {
		t.Errorf("NFS connections = %d, want 2", got)
	}
	if !strings.Contains(logs.String(), "reconnected") {
		t.Errorf("log = %q, want a debug line about the reconnect", logs.String())
	}
	// A later call uses the new connection.
	if _, err := c.GetAttr(t.Context(), fk.mountFH); err != nil {
		t.Errorf("GetAttr() after reconnect = %v", err)
	}
	if got := fk.nfsConnections(); got != 2 {
		t.Errorf("NFS connections = %d, want still 2", got)
	}
}

func TestReconnectAfterIdleDisconnect(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	c := dialClient(t, fk)
	fk.dropConnections()
	data, eof, err := c.Read(t.Context(), s.file.fh, 0, 5)
	if err != nil || string(data) != "hello" || eof {
		t.Errorf("Read() = %q, %v, %v, want hello after the server dropped the idle connection", data, eof, err)
	}
}

func TestReconnectGivesUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		fk.sample()
		c := dialClient(t, fk)
		fk.refuse[testAddr] = true
		fk.dropConnections()
		start := time.Now()
		_, err := c.GetAttr(t.Context(), fk.mountFH)
		if !errors.Is(err, errRefused) {
			t.Errorf("GetAttr() = %v, want %v", err, errRefused)
		}
		if got := time.Since(start); got > 2*time.Second {
			t.Errorf("GetAttr() took %v, want at most the retry budget of 2s", got)
		}
		if got := len(fk.dialedAddrs()); got < 5 {
			t.Errorf("dials = %d, want repeated attempts with backoff", got)
		}
	})
}

func TestReconnectWithoutBudgetTriesOnce(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk, func(cfg *proto.Config) { cfg.RetryTimeout = 0 })
	fk.refuse[testAddr] = true
	fk.dropConnections()
	before := len(fk.dialedAddrs())
	if _, err := c.GetAttr(t.Context(), fk.mountFH); !errors.Is(err, errRefused) {
		t.Errorf("GetAttr() = %v, want %v", err, errRefused)
	}
	if got := len(fk.dialedAddrs()) - before; got != 1 {
		t.Errorf("dials = %d, want 1", got)
	}
}

func TestReconnectLimit(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func([]byte) reply { return reply{drop: true} })
	if _, err := c.GetAttr(t.Context(), fk.mountFH); err == nil {
		t.Fatal("GetAttr() succeeded against a server that always drops, want an error")
	}
	if got, want := fk.nfsConnections(), 1+maxReconnects; got != want {
		t.Errorf("NFS connections = %d, want %d", got, want)
	}
}

func TestReconnectPingFails(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		fk.sample()
		c := dialClient(t, fk, func(cfg *proto.Config) { cfg.RetryTimeout = time.Second })
		// A proxy that accepts the connection and drops it again: NULL
		// never gets an answer.
		fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_NULL, func([]byte) reply { return reply{drop: true} })
		fk.dropConnections()
		if _, err := c.GetAttr(t.Context(), fk.mountFH); err == nil {
			t.Error("GetAttr() succeeded although the NULL ping never answers, want an error")
		}
	})
}

func TestCallTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		fk.sample()
		c := dialClient(t, fk, func(cfg *proto.Config) { cfg.CallTimeout = time.Second })
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func([]byte) reply {
			select {
			case <-release:
			case <-time.After(time.Hour):
			}
			return reply{}
		})
		start := time.Now()
		_, err := c.GetAttr(t.Context(), fk.mountFH)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("GetAttr() = %v, want %v", err, context.DeadlineExceeded)
		}
		if got := time.Since(start); got != time.Second {
			t.Errorf("GetAttr() took %v, want the call timeout of 1s", got)
		}
	})
}

func TestContextCancelled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		fk.sample()
		c := dialClient(t, fk)
		before := fk.count(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR)
		done, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := c.GetAttr(done, fk.mountFH); !errors.Is(err, context.Canceled) {
			t.Errorf("GetAttr(cancelled ctx) = %v, want %v", err, context.Canceled)
		}
		if got := fk.count(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR); got != before {
			t.Errorf("GETATTR calls = %d, want %d: a cancelled context sends nothing", got, before)
		}

		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		started := make(chan struct{})
		fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func([]byte) reply {
			close(started)
			select {
			case <-release:
			case <-time.After(time.Hour):
			}
			return reply{}
		})
		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 1)
		go func() {
			_, err := c.GetAttr(ctx, fk.mountFH)
			errc <- err
		}()
		<-started
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Errorf("GetAttr(ctx cancelled in flight) = %v, want %v", err, context.Canceled)
		}
	})
}

func TestNilContext(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	c := dialClient(t, fk)
	var ctx context.Context
	if _, err := c.GetAttr(ctx, fk.mountFH); err != nil {
		t.Errorf("GetAttr(nil ctx) = %v", err)
	}
	if _, err := c.LookupPath(ctx, fk.mountFH, []string{"a.txt"}); err != nil {
		t.Errorf("LookupPath(nil ctx) = %v", err)
	}
	if _, _, _, err := c.ReadDir(ctx, fk.mountFH, 0, [8]byte{}, 4096); err != nil {
		t.Errorf("ReadDir(nil ctx) = %v", err)
	}
	if _, err := c.ReadLink(ctx, s.link.fh); err != nil {
		t.Errorf("ReadLink(nil ctx) = %v", err)
	}
	f, err := c.Open(ctx, s.file.fh)
	if err != nil {
		t.Fatalf("Open(nil ctx) = %v", err)
	}
	if n, _, err := f.ReadAt(ctx, make([]byte, 5), 0); err != nil || n != 5 {
		t.Errorf("ReadAt(nil ctx) = %d, %v", n, err)
	}
	if err := f.Close(ctx); err != nil {
		t.Errorf("Close(nil ctx) = %v", err)
	}
}

func TestServerStatusIsNotRetried(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	calls := failFirst(fk, 1<<30, nfs3.NFS3ERR_ACCES)
	if _, err := c.GetAttr(t.Context(), fk.mountFH); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("GetAttr() = %v, want %v", err, fs.ErrPermission)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("GETATTR calls = %d, want 1", got)
	}
	if got := fk.nfsConnections(); got != 1 {
		t.Errorf("NFS connections = %d, want 1", got)
	}
}

func TestBadReplyIsNotRetried(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	var calls atomic.Int32
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func([]byte) reply {
		calls.Add(1)
		return reply{body: []byte{0, 0, 0}}
	})
	if _, err := c.GetAttr(t.Context(), fk.mountFH); err == nil || errors.Is(err, proto.ErrVersionUnsupported) {
		t.Errorf("GetAttr(garbage) = %v, want a decoding error", err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("GETATTR calls = %d, want 1", got)
	}
}

func TestProcUnavailAfterDial(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func([]byte) reply { return reply{accept: acceptProcUnavail} })
	_, err := c.GetAttr(t.Context(), fk.mountFH)
	var ae *sunrpc.AcceptError
	if !errors.As(err, &ae) || ae.Stat != sunrpc.ProcUnavail || errors.Is(err, proto.ErrVersionUnsupported) {
		t.Errorf("GetAttr() = %v, want a PROC_UNAVAIL accept error that is not ErrVersionUnsupported", err)
	}
}
