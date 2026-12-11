package ftp

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestStatBigListingCached: a listing of 6000 entries, over a quarter of
// the cache budget, still answers the Stat calls that follow it.
func TestStatBigListingCached(t *testing.T) {
	t.Parallel()
	srv := start(t, manyFiles(6000), &ftptest.Options{NoMLSD: true})
	f := dialTo(t, srv, "/")
	for i := range 10 {
		if _, err := f.Stat(fmt.Sprintf("f%04d", i*500)); err != nil {
			t.Fatalf("Stat %d: %v", i, err)
		}
	}
	if n := srv.Count("LIST"); n != 1 {
		t.Errorf("server saw %d LIST commands for 10 Stat calls, want 1", n)
	}
}

// TestStatListingHasListTimeout: Stat without MLST lists the parent, which
// may take longer than one command; it has ListTimeout and not CallTimeout.
func TestStatListingHasListTimeout(t *testing.T) {
	t.Parallel()
	// 30 lines of about 60 bytes in 400-byte chunks, 300 ms apart, take
	// about 1.5 s.
	synctest.Test(t, func(t *testing.T) {
		srv, dial := memStart(t, manyFiles(30), &ftptest.Options{NoMLSD: true, ChunkSize: 400, ChunkDelay: 300 * time.Millisecond})
		f := memDial(t, srv, dial, "/", WithTimeouts(0, 700*time.Millisecond, 700*time.Millisecond, -1), WithListTimeout(20*time.Second))
		if _, err := f.Stat("f0029"); err != nil {
			t.Errorf("Stat of a name in a slow listing: %v", err)
		}
	})
}

// doneCtx is a context that is past its deadline while its timer has not
// fired yet: Err is nil, Deadline is behind us.
type doneCtx struct{ context.Context }

func (doneCtx) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }

func TestProbesTimedOut(t *testing.T) {
	t.Parallel()
	errProbe := errors.New("probe failed")
	listCtx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-listCtx.Done()
	tests := []struct {
		name   string
		parent context.Context
		ctx    context.Context
		err    error
		want   bool
	}{
		{name: "ListTimeout ended the probes", parent: context.Background(), ctx: listCtx, err: errProbe, want: true},
		{name: "no error", parent: context.Background(), ctx: listCtx, want: false},
		{name: "caller's deadline passed, timer not yet fired", parent: doneCtx{context.Background()}, ctx: listCtx, err: errProbe, want: false},
		{name: "caller cancelled", parent: listCtx, ctx: listCtx, err: errProbe, want: false},
		{name: "time left", parent: context.Background(), ctx: context.Background(), err: errProbe, want: false},
	}
	for _, tc := range tests {
		if got := probesTimedOut(tc.parent, tc.ctx, tc.err); got != tc.want {
			t.Errorf("%s: probesTimedOut = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestReadDirCallerDeadlineIsAnError: the caller's deadline ends the probes
// of a complete listing; that is an error, not a partial success.
func TestReadDirCallerDeadlineIsAnError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, dial := memStart(t, manyFiles(300), &ftptest.Options{
			NoMLSD: true, ListFormat: ftptest.ListGarbage,
			Fault: func(cmd, _ string) *ftptest.Fault {
				if cmd == "CWD" {
					time.Sleep(5 * time.Millisecond) // 300 probes take much longer than the deadline
				}
				return nil
			},
		})
		f := memDial(t, srv, dial, "/")
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		ents, err := f.ReadDirContext(ctx, ".")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ReadDirContext = %d entries, %v; want a deadline error", len(ents), err)
		}
	})
}
