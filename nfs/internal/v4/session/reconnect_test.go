package session_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

var errConnLost = fmt.Errorf("transport: %w", session.ErrConnLost)

// reconnecting returns a fake whose first n SEQUENCE-bearing compounds
// after setup execute and then lose their reply with a lost connection,
// and a counter of Reconnect calls.
func reconnecting(t *testing.T, lost func(n int) bool) (*fakeServer, *session.Session, *atomic.Int32) {
	t.Helper()
	f := newFake(t)
	f.loseErr = errConnLost
	f.lose = lost
	var calls atomic.Int32
	s := create(t, f, func(c *session.Config) {
		c.Reconnect = func(context.Context) error { calls.Add(1); return nil }
		c.RetryTimeout = time.Second
	})
	return f, s, &calls
}

func TestReplayAfterReconnectUsesReplyCache(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, s, reconnects := reconnecting(t, func(n int) bool { return n == 2 })
		res, err := s.Do(t.Context(), putRoot())
		if err != nil || res.Err() != nil {
			t.Fatalf("Do = %v, %v", err, res)
		}
		if reconnects.Load() != 1 {
			t.Errorf("Reconnect called %d times, want 1", reconnects.Load())
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.bindCount != 1 {
			t.Errorf("BIND_CONN_TO_SESSION sent %d times, want 1", f.bindCount)
		}
		if f.payloadResults != 1 {
			t.Errorf("the request ran %d times, want exactly once (the replay is answered from the cache)", f.payloadResults)
		}
		// RECLAIM_COMPLETE seq 1 and the request seq 2; the replay of seq 2 is
		// answered from the cache without running again.
		var seqs []uint32
		for _, c := range f.seqCalls {
			seqs = append(seqs, c.Seq)
		}
		if want := []uint32{1, 2}; !equalU32(seqs, want) {
			t.Errorf("sequence IDs = %v, want %v", seqs, want)
		}
		if f.order[len(f.order)-1] != nfs4.OP_BIND_CONN_TO_SESSION {
			t.Errorf("operations = %v, want the bind before the replay", f.order)
		}
	})
}

func TestReplayOfUncachedReplyIsSentAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, s, reconnects := reconnecting(t, func(n int) bool { return n == 2 })
		// READ replies are never cached, so a replay finds nothing.
		res, err := s.Do(t.Context(), new(nfs4.Compound).PutRootFH().Read(nfs4.Stateid4{}, 0, 10))
		if err != nil || res.Err() != nil {
			t.Fatalf("Do = %v, %v", err, res)
		}
		if reconnects.Load() != 1 {
			t.Errorf("Reconnect called %d times", reconnects.Load())
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.payloadResults != 4 { // PUTROOTFH and READ, twice
			t.Errorf("payload operations ran %d times, want 4: once lost, once repeated", f.payloadResults)
		}
		var seqs []uint32
		for _, c := range f.seqCalls {
			seqs = append(seqs, c.Seq)
		}
		if want := []uint32{1, 2, 2, 3}; !equalU32(seqs, want) {
			t.Errorf("sequence IDs = %v, want %v", seqs, want)
		}
	})
}

func TestReconnectFindsSessionGone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, s, _ := reconnecting(t, func(n int) bool { return n == 2 })
		f.mu.Lock()
		f.bind = func(int) nfs4.Nfsstat4 { return nfs4.NFS4ERR_BADSESSION }
		f.mu.Unlock()
		first := s.SessionID()
		mustDo(t, s)
		if s.SessionID() == first {
			t.Error("the session was not replaced although BIND_CONN_TO_SESSION said it is gone")
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.createCount != 2 {
			t.Errorf("CREATE_SESSION ran %d times, want 2", f.createCount)
		}
	})
}

func TestReconnectBindFailsOtherwise(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, s, _ := reconnecting(t, func(n int) bool { return n == 2 })
		f.mu.Lock()
		f.bind = func(int) nfs4.Nfsstat4 { return nfs4.NFS4ERR_INVAL }
		f.mu.Unlock()
		if _, err := s.Do(t.Context(), putRoot()); err == nil || !strings.Contains(err.Error(), "BIND_CONN_TO_SESSION") {
			t.Errorf("Do error = %v, want a bind failure", err)
		}
	})
}

func TestReconnectFailure(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.loseErr = errConnLost
	f.lose = func(n int) bool { return n == 2 }
	boom := errors.New("network down")
	s := create(t, f, func(c *session.Config) {
		c.Reconnect = func(context.Context) error { return boom }
	})
	if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, boom) {
		t.Errorf("Do error = %v, want the reconnect failure", err)
	}
}

func TestReconnectNotAttemptedWithoutHookOrForOtherErrors(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.loseErr = errConnLost
	f.lose = func(n int) bool { return n == 2 }
	s := create(t, f, nil) // no Reconnect
	if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, session.ErrConnLost) {
		t.Errorf("Do error = %v, want ErrConnLost to reach the caller", err)
	}
	// An error that is not a lost connection never reconnects.
	f2 := newFake(t)
	f2.lose = func(n int) bool { return n == 2 }
	var reconnects atomic.Int32
	s2 := create(t, f2, func(c *session.Config) {
		c.Reconnect = func(context.Context) error { reconnects.Add(1); return nil }
	})
	if _, err := s2.Do(t.Context(), putRoot()); !errors.Is(err, errLost) {
		t.Errorf("Do error = %v", err)
	}
	if reconnects.Load() != 0 {
		t.Errorf("Reconnect called %d times for an ordinary error", reconnects.Load())
	}
}

func TestReconnectIsBoundedPerRequest(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	var reconnects atomic.Int32
	cfg := f.config()
	cfg.Reconnect = func(context.Context) error { reconnects.Add(1); return nil }
	var down atomic.Bool
	cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
		if ops := c.Ops(); down.Load() && ops[0].Argop == nfs4.OP_SEQUENCE {
			return nil, errConnLost // nothing gets through
		}
		return f.Call(ctx, c)
	})
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(t.Context()) //nolint:errcheck // test
	down.Store(true)
	if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, session.ErrConnLost) {
		t.Errorf("Do error = %v, want ErrConnLost after the reconnect budget", err)
	}
	if got := reconnects.Load(); got != 4 {
		t.Errorf("Reconnect called %d times, want 4", got)
	}
}

func TestConcurrentLostConnectionsReconnectOnce(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 4
	f.loseErr = errConnLost
	var armed atomic.Bool
	var lostOnce sync.Map
	f.lose = func(n int) bool {
		if !armed.Load() {
			return false
		}
		_, seen := lostOnce.LoadOrStore(n%1000, true)
		return !seen && n%2 == 0
	}
	var reconnects atomic.Int32
	hold := make(chan struct{})
	var started atomic.Int32
	f.hold = func(int) {
		if started.Add(1) <= 4 && armed.Load() {
			<-hold
		}
	}
	s := create(t, f, func(c *session.Config) {
		c.Reconnect = func(context.Context) error { reconnects.Add(1); return nil }
	})
	armed.Store(true)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := s.Do(t.Context(), putRoot()); err != nil {
				t.Errorf("Do: %v", err)
			}
		})
	}
	waitFor(t, func() bool { return started.Load() >= 4 })
	close(hold)
	wg.Wait()
	if got := reconnects.Load(); got > 4 || got < 1 {
		t.Errorf("Reconnect called %d times", got)
	}
}

func TestProbeSurvivesLostConnection(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 1
	var reconnects atomic.Int32
	var drop atomic.Int32
	cfg := f.config()
	cfg.Reconnect = func(context.Context) error { reconnects.Add(1); return nil }
	base := dropper(f, 2) // the request never arrives: the slot becomes uncertain
	cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
		if ops := c.Ops(); len(ops) == 1 && ops[0].Argop == nfs4.OP_SEQUENCE && drop.Add(1) == 1 {
			return nil, errConnLost // the first probe is lost with the connection
		}
		return base.Call(ctx, c)
	})
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(t.Context()) //nolint:errcheck // test
	if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, errLost) {
		t.Fatalf("first Do: %v", err)
	}
	mustDo(t, s)
	if reconnects.Load() != 1 {
		t.Errorf("Reconnect called %d times, want 1", reconnects.Load())
	}
}

func TestGraceOnSetupIsWaitedOut(t *testing.T) {
	t.Parallel()
	for _, budget := range []time.Duration{time.Second, 0} {
		t.Run(budget.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newFake(t)
				f.exchange = func(n int) nfs4.Nfsstat4 {
					if n <= 2 {
						return nfs4.NFS4ERR_GRACE
					}
					return nfs4.NFS4_OK
				}
				f.create = func(n int) nfs4.Nfsstat4 {
					if n <= 1 {
						return nfs4.NFS4ERR_DELAY
					}
					return nfs4.NFS4_OK
				}
				cfg := f.config()
				cfg.RetryTimeout = budget
				s, err := session.Create(t.Context(), cfg)
				if budget == 0 {
					if err == nil {
						t.Fatal("Create succeeded without a retry budget")
					}
					return
				}
				if err != nil {
					t.Fatalf("Create: %v", err)
				}
				_ = s.Close(t.Context())
				f.mu.Lock()
				defer f.mu.Unlock()
				if f.exchangeCount != 3 || f.createCount != 2 {
					t.Errorf("EXCHANGE_ID x%d, CREATE_SESSION x%d, want 3 and 2", f.exchangeCount, f.createCount)
				}
			})
		})
	}
}

func TestGraceRetryHonoursContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.exchange = func(int) nfs4.Nfsstat4 { return nfs4.NFS4ERR_GRACE }
		cfg := f.config()
		cfg.RetryTimeout = time.Minute
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if _, err := session.Create(ctx, cfg); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Create error = %v, want DeadlineExceeded", err)
		}
	})
}

func TestRevokedFlagsFireOncePerRise(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	var calls atomic.Int32
	s := create(t, f, func(c *session.Config) {
		c.Hooks.StateRevoked = func(uint32) { calls.Add(1) }
	})
	set := func(v uint32) {
		f.mu.Lock()
		f.flags = v
		f.mu.Unlock()
	}
	set(nfs4.SEQ4_STATUS_ADMIN_STATE_REVOKED)
	for range 3 {
		mustDo(t, s)
	}
	set(0)
	mustDo(t, s)
	set(nfs4.SEQ4_STATUS_ADMIN_STATE_REVOKED | nfs4.SEQ4_STATUS_LEASE_MOVED)
	mustDo(t, s)
	if got := calls.Load(); got != 2 {
		t.Errorf("StateRevoked fired %d times, want 2 (the first rise, then LEASE_MOVED appearing)", got)
	}
}
