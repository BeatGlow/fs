package session_test

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

// TestNotBoundDuringBindDoesNotRebuildSession covers L3. A reconnect is
// binding the new connection when a second request runs on it and gets
// NFS4ERR_CONN_NOT_BOUND_TO_SESSION. The bind then succeeds, so the session
// is fine and must not be replaced.
func TestNotBoundDuringBindDoesNotRebuildSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.loseErr = errConnLost
		f.lose = func(n int) bool { return n == 2 } // request A: runs, reply lost
		binding := make(chan struct{})
		releaseBind := make(chan struct{})
		f.bind = func(int) nfs4.Nfsstat4 {
			close(binding)
			<-releaseBind
			return nfs4.NFS4_OK
		}
		rejected := make(chan struct{})
		f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
			if n == 3 { // request B, sent while the bind is under way
				defer close(rejected)
				return nfs4.NFS4ERR_CONN_NOT_BOUND_TO_SESSION
			}
			return nfs4.NFS4_OK
		}
		var replaced atomic.Int32
		s := create(t, f, func(c *session.Config) {
			c.Reconnect = func(context.Context) error { return nil }
			c.RetryTimeout = time.Second
			c.Hooks.SessionReplaced = func() { replaced.Add(1) }
		})
		before := s.SessionID()

		type outcome struct {
			res *nfs4.Result
			err error
		}
		run := func() chan outcome {
			ch := make(chan outcome, 1)
			go func() {
				res, err := s.Do(t.Context(), putRoot())
				ch <- outcome{res, err}
			}()
			return ch
		}
		a := run()
		<-binding // A's reconnect is inside BIND_CONN_TO_SESSION
		b := run()
		<-rejected // B has been told its connection is not bound
		close(releaseBind)

		for name, ch := range map[string]chan outcome{"A": a, "B": b} {
			o := <-ch
			if o.err != nil || o.res.Err() != nil {
				t.Errorf("request %s: %v, %v", name, o.err, o.res)
			}
		}
		f.mu.Lock()
		creates := f.createCount
		f.mu.Unlock()
		if creates != 1 || replaced.Load() != 0 || s.SessionID() != before {
			t.Errorf("session was rebuilt: %d CREATE_SESSION calls, %d replacements, id changed %v; want the original session",
				creates, replaced.Load(), s.SessionID() != before)
		}
	})
}

// TestNotBoundWithoutBindReplacesSession checks the other side of L3: when
// no bind succeeded since the request was sent, the server really lost the
// binding and the session is replaced.
func TestNotBoundWithoutBindReplacesSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
			if n == 2 {
				return nfs4.NFS4ERR_CONN_NOT_BOUND_TO_SESSION
			}
			return nfs4.NFS4_OK
		}
		var replaced atomic.Int32
		s := create(t, f, func(c *session.Config) { c.Hooks.SessionReplaced = func() { replaced.Add(1) } })
		mustDo(t, s)
		if replaced.Load() != 1 {
			t.Errorf("session replaced %d times, want 1", replaced.Load())
		}
	})
}
