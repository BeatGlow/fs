package session_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

func create(t *testing.T, f *fakeServer, mod func(*session.Config)) *session.Session {
	t.Helper()
	cfg := f.config()
	if mod != nil {
		mod(&cfg)
	}
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func putRoot() *nfs4.Compound { return new(nfs4.Compound).PutRootFH() }

func mustDo(t *testing.T, s *session.Session) *nfs4.Result {
	t.Helper()
	res, err := s.Do(t.Context(), putRoot())
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if err := res.Err(); err != nil {
		t.Fatalf("Do result: %v", err)
	}
	return res
}

func TestCreateNegotiation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		grant     uint32
		cfg       func(*session.Config)
		wantSlots int
	}{
		{name: "default cap of 64, server grants 8", grant: 8, wantSlots: 8},
		{name: "config caps the slots", grant: 8, cfg: func(c *session.Config) { c.MaxSlots = 3 }, wantSlots: 3},
		{name: "server grants fewer", grant: 2, cfg: func(c *session.Config) { c.MaxSlots = 16 }, wantSlots: 2},
		{name: "one slot", grant: 1, wantSlots: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			f.grant = tt.grant
			s := create(t, f, tt.cfg)
			if got := s.Slots(); got != tt.wantSlots {
				t.Errorf("Slots() = %d, want %d", got, tt.wantSlots)
			}
			if got := s.MaxOps(); got != 64 {
				t.Errorf("MaxOps() = %d, want 64", got)
			}
			if s.ClientID() == 0 || s.SessionID() == [16]byte{} {
				t.Errorf("ClientID = %d, SessionID = %x", s.ClientID(), s.SessionID())
			}
		})
	}
}

func TestCreateRequests(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	s := create(t, f, func(c *session.Config) {
		c.MaxSlots = 5
		c.MaxRequestSize, c.MaxResponseSize = 100000, 200000
		c.Owner = "owner-A"
	})
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.exchangeArgs) != 1 || len(f.createArgs) != 1 || len(f.reclaim) != 1 {
		t.Fatalf("EXCHANGE_ID x%d, CREATE_SESSION x%d, RECLAIM_COMPLETE x%d, want one of each",
			len(f.exchangeArgs), len(f.createArgs), len(f.reclaim))
	}
	ex := f.exchangeArgs[0]
	if ex.StateProtect.How != nfs4.SP4_NONE || ex.Flags&nfs4.EXCHGID4_FLAG_USE_NON_PNFS == 0 ||
		string(ex.Clientowner.Ownerid) != "owner-A" || ex.Clientowner.Verifier == (nfs4.Verifier4{}) {
		t.Errorf("EXCHANGE_ID args = %+v", ex)
	}
	cs := f.createArgs[0]
	if cs.Clientid != 1 || cs.Sequence != 7 {
		t.Errorf("CREATE_SESSION clientid %d seq %d, want 1 and the EXCHANGE_ID sequence 7", cs.Clientid, cs.Sequence)
	}
	if cs.Flags&nfs4.CREATE_SESSION4_FLAG_CONN_BACK_CHAN != 0 || cs.CbProgram != 0 {
		t.Errorf("CREATE_SESSION asks for a back channel: flags %#x program %d", cs.Flags, cs.CbProgram)
	}
	fc := cs.ForeChanAttrs
	if fc.Maxrequests != 5 || fc.Maxrequestsize != 100000 || fc.Maxresponsesize != 200000 || fc.Headerpadsize != 0 {
		t.Errorf("fore channel attrs = %+v", fc)
	}
	if f.reclaim[0] {
		t.Error("RECLAIM_COMPLETE rca_one_fs = true, want false")
	}
	if got := s.MaxRequestSize(); got != 100000 {
		t.Errorf("MaxRequestSize() = %d", got)
	}
	if got := s.MaxResponseSize(); got != 200000 {
		t.Errorf("MaxResponseSize() = %d", got)
	}
}

func TestCreateOwnersAreUnique(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	create(t, f, nil)
	create(t, f, nil)
	f.mu.Lock()
	defer f.mu.Unlock()
	a, b := f.exchangeArgs[0].Clientowner, f.exchangeArgs[1].Clientowner
	if bytes.Equal(a.Ownerid, b.Ownerid) {
		t.Errorf("two clients share owner %q", a.Ownerid)
	}
	if a.Verifier == b.Verifier {
		t.Errorf("two clients share verifier %x", a.Verifier)
	}
	if !strings.HasPrefix(string(a.Ownerid), "github.com/BeatGlow/fs") {
		t.Errorf("owner %q does not identify the client", a.Ownerid)
	}
}

func TestCreateErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		mod  func(*fakeServer, *session.Config)
		is   error
		text string
	}{
		{name: "minor version mismatch", is: session.ErrMinorVersion,
			mod: func(f *fakeServer, _ *session.Config) {
				f.exchange = func(int) nfs4.Nfsstat4 { return nfs4.NFS4ERR_MINOR_VERS_MISMATCH }
			}},
		{name: "exchange id refused", text: "NFS4ERR_CLID_INUSE",
			mod: func(f *fakeServer, _ *session.Config) {
				f.exchange = func(int) nfs4.Nfsstat4 { return nfs4.NFS4ERR_CLID_INUSE }
			}},
		{name: "create session refused", text: "NFS4ERR_NOSPC",
			mod: func(f *fakeServer, _ *session.Config) {
				f.create = func(int) nfs4.Nfsstat4 { return nfs4.NFS4ERR_NOSPC }
			}},
		{name: "state protection other than none", is: session.ErrProtocol,
			mod: func(f *fakeServer, _ *session.Config) {
				f.exchangeResOK = func(r *nfs4.EXCHANGEID4resok) { r.StateProtect.How = nfs4.SP4_MACH_CRED }
			}},
		{name: "data server only", is: session.ErrProtocol,
			mod: func(f *fakeServer, _ *session.Config) {
				f.exchangeResOK = func(r *nfs4.EXCHANGEID4resok) { r.Flags = nfs4.EXCHGID4_FLAG_USE_PNFS_DS }
			}},
		{name: "no slots granted", is: session.ErrProtocol,
			mod: func(f *fakeServer, _ *session.Config) {
				f.createResOK = func(r *nfs4.CREATESESSION4resok) { r.ForeChanAttrs.Maxrequests = 0 }
			}},
		{name: "unusable sizes", is: session.ErrProtocol,
			mod: func(f *fakeServer, _ *session.Config) {
				f.createResOK = func(r *nfs4.CREATESESSION4resok) { r.ForeChanAttrs.Maxresponsesize = 100 }
			}},
		{name: "nil caller", text: "nil Caller",
			mod: func(_ *fakeServer, c *session.Config) { c.Caller = nil }},
		{name: "minor 0", text: "no sessions",
			mod: func(_ *fakeServer, c *session.Config) { c.Minor = 0 }},
		{name: "minor 3", text: "no sessions",
			mod: func(_ *fakeServer, c *session.Config) { c.Minor = 3 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			cfg := f.config()
			tt.mod(f, &cfg)
			s, err := session.Create(t.Context(), cfg)
			if err == nil {
				_ = s.Close(t.Context())
				t.Fatal("Create succeeded")
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("error = %v, want Is %v", err, tt.is)
			}
			if tt.text != "" && !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error = %v, want text %q", err, tt.text)
			}
		})
	}
}

func TestCreateTransportError(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	cfg := session.Config{Minor: 1, Caller: session.CallerFunc(func(context.Context, *nfs4.Compound) (*nfs4.Result, error) {
		return nil, boom
	})}
	if _, err := session.Create(t.Context(), cfg); !errors.Is(err, boom) {
		t.Errorf("Create error = %v, want boom", err)
	}
}

func TestDoSequencing(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	s := create(t, f, nil)
	cp := putRoot()
	for range 3 {
		res, err := s.Do(t.Context(), cp) // the same Compound can be sent again
		if err != nil || res.Err() != nil {
			t.Fatalf("Do = %v, %v", err, res)
		}
		if len(res.Ops) != 1 || res.Ops[0].Resop != nfs4.OP_PUTROOTFH {
			t.Fatalf("result ops = %+v, want just PUTROOTFH (SEQUENCE stripped)", res.Ops)
		}
		if err := res.OpStatus(0, nfs4.OP_PUTROOTFH); err != nil {
			t.Errorf("OpStatus(0): %v", err)
		}
	}
	// RECLAIM_COMPLETE took seq 1 of slot 0; the three Do calls follow.
	var seqs []uint32
	for _, c := range f.calls() {
		if c.Slot == 0 {
			seqs = append(seqs, c.Seq)
		}
	}
	if want := []uint32{1, 2, 3, 4}; !equalU32(seqs, want) {
		t.Errorf("slot 0 sequence IDs = %v, want %v", seqs, want)
	}
	if cp.Len() != 1 {
		t.Errorf("Do changed the caller's compound: %d operations", cp.Len())
	}
}

func equalU32(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDoBadCompound(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	s := create(t, f, nil)
	before := len(f.calls())
	if _, err := s.Do(t.Context(), new(nfs4.Compound).Lookup("a/b")); !errors.Is(err, nfs4.ErrBadName) {
		t.Errorf("error = %v, want ErrBadName", err)
	}
	if got := len(f.calls()); got != before {
		t.Errorf("a bad compound reached the server")
	}
}

func TestDoServerFailureIsAResult(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
		if n == 2 {
			return nfs4.NFS4ERR_REQ_TOO_BIG
		}
		return nfs4.NFS4_OK
	}
	s := create(t, f, nil)
	res, err := s.Do(t.Context(), putRoot())
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	var oe *nfs4.OpError
	if !errors.As(res.Err(), &oe) || oe.Status != nfs4.NFS4ERR_REQ_TOO_BIG || oe.Op != nfs4.OP_SEQUENCE {
		t.Errorf("result error = %v, want SEQUENCE NFS4ERR_REQ_TOO_BIG", res.Err())
	}
	// The slot's sequence ID did not move, so the next request reuses it.
	mustDo(t, s)
	calls := f.calls()
	if calls[1].Seq != 2 || calls[2].Seq != 2 || calls[2].Status != nfs4.NFS4_OK {
		t.Errorf("calls = %+v, want the failed and the next request to share seq 2", calls)
	}
}

func TestDoDelayRetriesSameSlotAndSeq(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
			if n >= 2 && n <= 4 {
				return nfs4.NFS4ERR_DELAY
			}
			return nfs4.NFS4_OK
		}
		s := create(t, f, func(c *session.Config) { c.RetryTimeout = time.Minute })
		start := time.Now()
		mustDo(t, s)
		if time.Since(start) == 0 {
			t.Error("retries did not back off")
		}
		calls := f.calls()
		if len(calls) != 5 { // RECLAIM_COMPLETE + 3 DELAY + success
			t.Fatalf("%d SEQUENCE calls, want 5: %+v", len(calls), calls)
		}
		for _, c := range calls[1:] {
			if c.Slot != 0 || c.Seq != 2 {
				t.Errorf("retry used slot %d seq %d, want slot 0 seq 2", c.Slot, c.Seq)
			}
		}
	})
}

func TestDoDelayGivesUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
			if n >= 2 {
				return nfs4.NFS4ERR_DELAY
			}
			return nfs4.NFS4_OK
		}
		s := create(t, f, func(c *session.Config) { c.RetryTimeout = 2 * time.Second })
		start := time.Now()
		res, err := s.Do(t.Context(), putRoot())
		if err != nil {
			t.Fatal(err)
		}
		var oe *nfs4.OpError
		if !errors.As(res.Err(), &oe) || oe.Status != nfs4.NFS4ERR_DELAY {
			t.Errorf("result error = %v, want NFS4ERR_DELAY", res.Err())
		}
		if el := time.Since(start); el > 3*time.Second {
			t.Errorf("retried for %v with a 2s budget", el)
		}
		// No budget: the first DELAY comes back at once.
		f2 := newFake(t)
		s2 := create(t, f2, nil)
		f2.mu.Lock()
		f2.failSeq = func(int, *nfs4.SEQUENCE4args) nfs4.Nfsstat4 { return nfs4.NFS4ERR_DELAY }
		f2.mu.Unlock()
		if res, err := s2.Do(t.Context(), putRoot()); err != nil || res.Status != nfs4.NFS4ERR_DELAY {
			t.Errorf("Do without RetryTimeout = %v, %v, want DELAY result", res, err)
		}
	})
}

func TestDoDelayCancelled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
			if n >= 2 {
				return nfs4.NFS4ERR_DELAY
			}
			return nfs4.NFS4_OK
		}
		s := create(t, f, func(c *session.Config) { c.RetryTimeout = time.Hour })
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := s.Do(ctx, putRoot()); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error = %v, want DeadlineExceeded", err)
		}
		// The slot went back unchanged and is usable once the server calms down.
		f.mu.Lock()
		f.failSeq = nil
		f.mu.Unlock()
		mustDo(t, s)
	})
}

func TestDoSlotErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		status    nfs4.Nfsstat4
		wantRetir bool // slot 0 must not be used again
	}{
		{name: "misordered", status: nfs4.NFS4ERR_SEQ_MISORDERED, wantRetir: true},
		{name: "false retry", status: nfs4.NFS4ERR_SEQ_FALSE_RETRY, wantRetir: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
				if n == 2 {
					return tt.status
				}
				return nfs4.NFS4_OK
			}
			s := create(t, f, nil)
			mustDo(t, s)
			mustDo(t, s)
			var slots []uint32
			for _, c := range f.calls()[1:] {
				slots = append(slots, c.Slot)
			}
			// First attempt on slot 0 fails, the retry and the later request use slot 1.
			if want := []uint32{0, 1, 1}; !equalU32(slots, want) {
				t.Errorf("slots used = %v, want %v", slots, want)
			}
		})
	}
}

func TestDoRetiringEverySlotRecreatesSession(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 1
	var replaced atomic.Int32
	f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
		if n == 2 {
			return nfs4.NFS4ERR_SEQ_MISORDERED
		}
		return nfs4.NFS4_OK
	}
	s := create(t, f, func(c *session.Config) {
		c.Hooks.SessionReplaced = func() { replaced.Add(1) }
	})
	first := s.SessionID()
	mustDo(t, s)
	if s.SessionID() == first || replaced.Load() != 1 {
		t.Errorf("session %x replaced %d times, want a new session after losing the only slot", s.SessionID(), replaced.Load())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.exchangeCount != 1 {
		t.Errorf("EXCHANGE_ID ran %d times, want 1: the client ID is still good", f.exchangeCount)
	}
}

func TestDoBadSlotShrinksTable(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 8
	s := create(t, f, func(c *session.Config) { c.MaxSlots = 4 })
	// The server drops to two slots without saying so in SEQUENCE.
	f.mu.Lock()
	f.grant = 2
	f.mu.Unlock()
	var wg sync.WaitGroup
	hold := make(chan struct{})
	f.mu.Lock()
	f.hold = func(int) { <-hold }
	f.mu.Unlock()
	for range 4 {
		wg.Go(func() {
			if _, err := s.Do(t.Context(), putRoot()); err != nil {
				t.Errorf("Do: %v", err)
			}
		})
	}
	waitFor(t, func() bool {
		n := 0
		for _, c := range f.calls() {
			if c.Executed {
				n++
			}
		}
		return n >= 3 // reclaim + two held
	})
	f.mu.Lock()
	f.hold = nil
	f.mu.Unlock()
	close(hold)
	wg.Wait()
	for _, c := range f.calls() {
		if c.Status == nfs4.NFS4ERR_BADSLOT && c.Slot < 2 {
			t.Errorf("BADSLOT for slot %d, which the server still has", c.Slot)
		}
	}
	mustDo(t, s)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDoBadSlotZeroRecreates(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
		if n == 2 {
			return nfs4.NFS4ERR_BADSLOT
		}
		return nfs4.NFS4_OK
	}
	s := create(t, f, nil)
	first := s.SessionID()
	mustDo(t, s)
	if s.SessionID() == first {
		t.Error("BADSLOT on slot 0 did not create a new session")
	}
}

func TestDoSessionLost(t *testing.T) {
	t.Parallel()
	for _, st := range []nfs4.Nfsstat4{
		nfs4.NFS4ERR_BADSESSION, nfs4.NFS4ERR_DEADSESSION, nfs4.NFS4ERR_CONN_NOT_BOUND_TO_SESSION,
	} {
		t.Run(st.String(), func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
				if n == 2 {
					return st
				}
				return nfs4.NFS4_OK
			}
			var replaced, newClient atomic.Int32
			s := create(t, f, func(c *session.Config) {
				c.Hooks.SessionReplaced = func() { replaced.Add(1) }
				c.Hooks.ClientIDReplaced = func() { newClient.Add(1) }
			})
			first, client := s.SessionID(), s.ClientID()
			mustDo(t, s)
			if s.SessionID() == first {
				t.Error("session not replaced")
			}
			if s.ClientID() != client || newClient.Load() != 0 || replaced.Load() != 1 {
				t.Errorf("client %d -> %d, ClientIDReplaced %d, SessionReplaced %d; want same client and one session replacement",
					client, s.ClientID(), newClient.Load(), replaced.Load())
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if got := f.createArgs[1].Sequence; got != 8 {
				t.Errorf("second CREATE_SESSION sequence = %d, want 8 (one after the first)", got)
			}
			if !equalBools(f.reclaim, []bool{false, false}) {
				t.Errorf("RECLAIM_COMPLETE calls = %v", f.reclaim)
			}
		})
	}
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDoClientIDForgotten(t *testing.T) {
	t.Parallel()
	for _, st := range []nfs4.Nfsstat4{nfs4.NFS4ERR_STALE_CLIENTID, nfs4.NFS4ERR_EXPIRED} {
		t.Run(st.String(), func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
				if n == 2 {
					return nfs4.NFS4ERR_BADSESSION
				}
				return nfs4.NFS4_OK
			}
			f.create = func(n int) nfs4.Nfsstat4 {
				if n == 2 { // the re-creation with the old client ID
					return st
				}
				return nfs4.NFS4_OK
			}
			var newClient atomic.Int32
			s := create(t, f, func(c *session.Config) { c.Hooks.ClientIDReplaced = func() { newClient.Add(1) } })
			client := s.ClientID()
			mustDo(t, s)
			if s.ClientID() == client || newClient.Load() != 1 {
				t.Errorf("client %d -> %d, ClientIDReplaced %d, want a new client ID and one hook call", client, s.ClientID(), newClient.Load())
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.exchangeCount != 2 || f.createCount != 3 {
				t.Errorf("EXCHANGE_ID x%d, CREATE_SESSION x%d, want 2 and 3", f.exchangeCount, f.createCount)
			}
		})
	}
}

func TestDoRecoveryFails(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
		if n == 2 {
			return nfs4.NFS4ERR_BADSESSION
		}
		return nfs4.NFS4_OK
	}
	f.create = func(n int) nfs4.Nfsstat4 {
		if n >= 2 {
			return nfs4.NFS4ERR_SERVERFAULT
		}
		return nfs4.NFS4_OK
	}
	var failed atomic.Int32
	s := create(t, f, func(c *session.Config) { c.Hooks.RecoveryFailed = func(error) { failed.Add(1) } })
	if _, err := s.Do(t.Context(), putRoot()); err == nil || !strings.Contains(err.Error(), "recovery") {
		t.Errorf("Do error = %v, want a recovery failure", err)
	}
	if failed.Load() != 1 {
		t.Errorf("RecoveryFailed called %d times, want 1", failed.Load())
	}
	// The next request tries again and succeeds once the server recovers.
	f.mu.Lock()
	f.create = nil
	f.mu.Unlock()
	mustDo(t, s)
}

func TestDoGivesUpOnEndlessBadSession(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
		if n >= 2 && n%2 == 0 { // every request fails, each recovery's RECLAIM_COMPLETE works
			return nfs4.NFS4ERR_BADSESSION
		}
		return nfs4.NFS4_OK
	}
	s := create(t, f, nil)
	res, err := s.Do(t.Context(), putRoot())
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	var oe *nfs4.OpError
	if !errors.As(res.Err(), &oe) || oe.Status != nfs4.NFS4ERR_BADSESSION {
		t.Errorf("result error = %v, want BADSESSION after the recovery budget", res.Err())
	}
}

func TestDoConcurrentRecoveryRunsOnce(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	var killed atomic.Bool
	f.failSeq = func(_ int, a *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
		if killed.Load() && a.Sessionid[0] == 1 {
			return nfs4.NFS4ERR_BADSESSION
		}
		return nfs4.NFS4_OK
	}
	s := create(t, f, nil)
	killed.Store(true)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if _, err := s.Do(t.Context(), putRoot()); err != nil {
				t.Errorf("Do: %v", err)
			}
		})
	}
	wg.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createCount != 2 {
		t.Errorf("CREATE_SESSION ran %d times, want 2 (once at start, once for all six callers)", f.createCount)
	}
}

func TestUnknownOutcomeIsProbed(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 1
	f.lose = func(n int) bool { return n == 2 } // executed at the server, reply lost
	s := create(t, f, nil)
	// A READ reply is never cached, so the probe finds nothing to replay.
	withRead := func() *nfs4.Compound { return putRoot().Read(nfs4.Stateid4{}, 0, 1) }
	if _, err := s.Do(t.Context(), withRead()); !errors.Is(err, errLost) {
		t.Fatalf("first Do error = %v, want the transport error", err)
	}
	if _, err := s.Do(t.Context(), withRead()); err != nil {
		t.Fatal(err)
	}
	// RECLAIM_COMPLETE 1, lost request 2, probe 2 (answered as a retry of an
	// uncached reply), real request 3.
	var seqs []uint32
	var statuses []nfs4.Nfsstat4
	for _, c := range f.calls() {
		seqs = append(seqs, c.Seq)
		statuses = append(statuses, c.Status)
	}
	if want := []uint32{1, 2, 2, 3}; !equalU32(seqs, want) {
		t.Errorf("sequence IDs = %v, want %v", seqs, want)
	}
	if statuses[2] != nfs4.NFS4ERR_RETRY_UNCACHED_REP {
		t.Errorf("probe status = %v, want RETRY_UNCACHED_REP", statuses[2])
	}
}

// dropper returns a Caller that fails the calls whose SEQUENCE-compound
// number (counted from one) is in drop without letting them reach f.
func dropper(f *fakeServer, drop ...int) session.Caller {
	var n atomic.Int32
	return session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
		if ops := c.Ops(); len(ops) > 0 && ops[0].Argop == nfs4.OP_SEQUENCE {
			m := int(n.Add(1))
			for _, d := range drop {
				if m == d {
					return nil, errLost
				}
			}
		}
		return f.Call(ctx, c)
	})
}

func TestUnknownOutcomeRequestNeverArrived(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 1
	cfg := f.config()
	cfg.Caller = dropper(f, 2)
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(t.Context()) //nolint:errcheck // test
	if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, errLost) {
		t.Fatalf("first Do error = %v", err)
	}
	mustDo(t, s)
	// The server never saw seq 2, so it executes the probe as a new request.
	var seqs []uint32
	for _, c := range f.calls() {
		seqs = append(seqs, c.Seq)
		if !c.Executed {
			t.Errorf("call %+v was not executed", c)
		}
	}
	if want := []uint32{1, 2, 3}; !equalU32(seqs, want) {
		t.Errorf("sequence IDs = %v, want %v", seqs, want)
	}
}

func TestUnknownOutcomeProbeVerdicts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		probe     nfs4.Nfsstat4
		wantSlots []uint32 // slots used by the calls after the lost one
	}{
		{name: "false retry means consumed", probe: nfs4.NFS4ERR_SEQ_FALSE_RETRY, wantSlots: []uint32{0, 0}},
		{name: "misordered retires the slot", probe: nfs4.NFS4ERR_SEQ_MISORDERED, wantSlots: []uint32{0, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			f.grant = 2
			f.lose = func(n int) bool { return n == 2 }
			f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
				if n == 3 {
					return tt.probe
				}
				return nfs4.NFS4_OK
			}
			s := create(t, f, nil)
			if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, errLost) {
				t.Fatalf("first Do: %v", err)
			}
			mustDo(t, s)
			var slots []uint32
			for _, c := range f.calls()[2:] {
				slots = append(slots, c.Slot)
			}
			if !equalU32(slots, tt.wantSlots) {
				t.Errorf("slots after the lost call = %v, want %v", slots, tt.wantSlots)
			}
		})
	}
}

func TestUnknownOutcomeProbeDelayed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.grant = 1
		f.lose = func(n int) bool { return n == 2 }
		f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
			if n == 3 || n == 4 {
				return nfs4.NFS4ERR_DELAY // the original is still running
			}
			return nfs4.NFS4_OK
		}
		s := create(t, f, func(c *session.Config) { c.RetryTimeout = time.Minute })
		if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, errLost) {
			t.Fatalf("first Do: %v", err)
		}
		mustDo(t, s)
		calls := f.calls()
		last := calls[len(calls)-1]
		if last.Seq != 3 || !last.Executed {
			t.Errorf("last call = %+v, want the real request with seq 3", last)
		}
	})
}

func TestUnknownOutcomeProbeGivesUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.grant = 1
		f.lose = func(n int) bool { return n == 2 }
		f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
			if n >= 3 && n < 50 {
				return nfs4.NFS4ERR_DELAY
			}
			return nfs4.NFS4_OK
		}
		s := create(t, f, func(c *session.Config) { c.RetryTimeout = time.Second })
		if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, errLost) {
			t.Fatalf("first Do: %v", err)
		}
		res, err := s.Do(t.Context(), putRoot())
		if err != nil || res.Status != nfs4.NFS4ERR_DELAY {
			t.Errorf("Do while the probe is delayed = %v, %v, want a DELAY result", res, err)
		}
	})
}

func TestUnknownOutcomeProbeTransportAndSessionErrors(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 1
	f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
		if n == 3 { // the second probe to reach the server
			return nfs4.NFS4ERR_BADSESSION
		}
		return nfs4.NFS4_OK
	}
	cfg := f.config()
	// Compound 2 and the first probe (compound 3) never arrive.
	cfg.Caller = dropper(f, 2, 3)
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(t.Context()) //nolint:errcheck // test
	for i := range 2 {
		if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, errLost) {
			t.Fatalf("Do %d: error = %v, want the transport error", i, err)
		}
	}
	first := s.SessionID()
	mustDo(t, s) // probe hits BADSESSION, the session is replaced, the request runs
	if s.SessionID() == first {
		t.Error("session not replaced after the probe saw BADSESSION")
	}
}

func TestSequenceReplyMustMatch(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	s := create(t, f, nil)
	var bad atomic.Bool
	cfg := f.config()
	cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
		res, err := f.Call(ctx, c)
		if err == nil && bad.Load() && len(res.Ops) > 0 && res.Ops[0].Resop == nfs4.OP_SEQUENCE && res.Ops[0].Opsequence.Resok4 != nil {
			res.Ops[0].Opsequence.Resok4.Slotid++
		}
		return res, err
	})
	s2, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close(t.Context()) //nolint:errcheck // test
	_ = s
	bad.Store(true)
	if _, err := s2.Do(t.Context(), putRoot()); !errors.Is(err, session.ErrProtocol) {
		t.Errorf("error = %v, want ErrProtocol for a mismatched SEQUENCE reply", err)
	}
}

func TestSequenceReplyShapes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		mod  func(*nfs4.Result)
	}{
		{"empty reply with OK status", func(r *nfs4.Result) { r.Ops, r.Status = nil, nfs4.NFS4_OK }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			var bad atomic.Bool
			cfg := f.config()
			cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
				res, err := f.Call(ctx, c)
				if err == nil && bad.Load() {
					tt.mod(res)
				}
				return res, err
			})
			s, err := session.Create(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close(t.Context()) //nolint:errcheck // test
			bad.Store(true)
			if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, session.ErrProtocol) {
				t.Errorf("error = %v, want ErrProtocol", err)
			}
		})
	}
}

func TestCompoundLevelRejection(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	var reject atomic.Bool
	cfg := f.config()
	cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
		if reject.Load() {
			return &nfs4.Result{Status: nfs4.NFS4ERR_BADXDR}, nil // no operations executed
		}
		return f.Call(ctx, c)
	})
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(t.Context()) //nolint:errcheck // test
	reject.Store(true)
	res, err := s.Do(t.Context(), putRoot())
	if err != nil || res.Status != nfs4.NFS4ERR_BADXDR {
		t.Errorf("Do = %v, %v, want the compound status in the result", res, err)
	}
	reject.Store(false)
	mustDo(t, s) // the slot's sequence ID was not consumed by the rejected compound
}

func TestStatusFlags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		flags       uint32
		wantRevoked uint32
	}{
		{name: "none", flags: 0},
		{name: "callback path down is only logged", flags: nfs4.SEQ4_STATUS_CB_PATH_DOWN | nfs4.SEQ4_STATUS_BACKCHANNEL_FAULT},
		{name: "all state revoked", flags: nfs4.SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED, wantRevoked: nfs4.SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED},
		{name: "mixed", flags: nfs4.SEQ4_STATUS_ADMIN_STATE_REVOKED | nfs4.SEQ4_STATUS_CB_PATH_DOWN | nfs4.SEQ4_STATUS_RESTART_RECLAIM_NEEDED,
			wantRevoked: nfs4.SEQ4_STATUS_ADMIN_STATE_REVOKED | nfs4.SEQ4_STATUS_RESTART_RECLAIM_NEEDED},
		{name: "unknown bit is logged", flags: 1 << 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			var got atomic.Uint32
			var logs syncBuffer
			s := create(t, f, func(c *session.Config) {
				c.Hooks.StateRevoked = func(fl uint32) { got.Store(fl) }
				c.Logger = logx.New(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			})
			f.mu.Lock()
			f.flags = tt.flags
			f.mu.Unlock()
			mustDo(t, s)
			mustDo(t, s)
			if got.Load() != tt.wantRevoked {
				t.Errorf("StateRevoked flags = %#x, want %#x", got.Load(), tt.wantRevoked)
			}
			if tt.flags != 0 && !strings.Contains(logs.String(), "SEQUENCE status flags") {
				t.Errorf("flags not logged: %q", logs.String())
			}
			if tt.flags != 0 && strings.Count(logs.String(), "SEQUENCE status flags") != 1 {
				t.Errorf("unchanged flags logged more than once: %q", logs.String())
			}
		})
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestTargetHighestSlot(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 4
	f.target = 4
	s := create(t, f, nil)
	f.mu.Lock()
	f.target = 1 // the server asks the client to use one slot
	f.mu.Unlock()
	mustDo(t, s)
	before := len(f.calls())
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() { mustDo(t, s) })
	}
	wg.Wait()
	for _, c := range f.calls()[before:] {
		if c.Slot != 0 {
			t.Errorf("slot %d used with a target of one slot", c.Slot)
		}
	}
	f.mu.Lock()
	f.target = 4
	f.mu.Unlock()
	mustDo(t, s) // lets the client learn the target is back
	if got := s.Slots(); got != 4 {
		t.Errorf("Slots() = %d, want the table size 4", got)
	}
}

func TestConcurrentDo(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.grant = 4
	s := create(t, f, nil)
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			for range 25 {
				if _, err := s.Do(t.Context(), putRoot()); err != nil {
					t.Errorf("Do: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	maxSlot := uint32(0)
	for _, c := range f.calls() {
		maxSlot = max(maxSlot, c.Slot)
		if c.Status != nfs4.NFS4_OK {
			t.Errorf("call failed: %+v", c)
		}
	}
	if maxSlot >= 4 {
		t.Errorf("slot %d used with a table of 4", maxSlot)
	}
}

func TestDoWaitsForSlotAndHonoursContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.grant = 1
		release := make(chan struct{})
		f.hold = func(n int) {
			if n == 2 {
				<-release
			}
		}
		s := create(t, f, nil)
		first := make(chan error, 1)
		go func() {
			_, err := s.Do(t.Context(), putRoot())
			first <- err
		}()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := s.Do(ctx, putRoot()); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Do waiting for a slot: error = %v, want DeadlineExceeded", err)
		}
		close(release)
		if err := <-first; err != nil {
			t.Errorf("first Do: %v", err)
		}
		mustDo(t, s)
	})
}

func TestClose(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	cfg := f.config()
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Errorf("second Close: %v", err)
	}
	f.mu.Lock()
	order := append([]nfs4.NfsOpnum4(nil), f.order...)
	f.mu.Unlock()
	want := []nfs4.NfsOpnum4{nfs4.OP_RECLAIM_COMPLETE, nfs4.OP_DESTROY_SESSION, nfs4.OP_DESTROY_CLIENTID}
	if len(order) != 3 || order[0] != want[0] || order[1] != want[1] || order[2] != want[2] {
		t.Errorf("operations = %v, want %v", order, want)
	}
	if _, err := s.Do(t.Context(), putRoot()); !errors.Is(err, session.ErrClosed) {
		t.Errorf("Do after Close: error = %v, want ErrClosed", err)
	}
}

func TestCloseReportsFailures(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	var fail atomic.Bool
	cfg := f.config()
	cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
		if fail.Load() {
			return nil, errLost
		}
		return f.Call(ctx, c)
	})
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	err = s.Close(t.Context())
	if !errors.Is(err, errLost) || !strings.Contains(err.Error(), "DESTROY_SESSION") || !strings.Contains(err.Error(), "DESTROY_CLIENTID") {
		t.Errorf("Close error = %v, want both failures", err)
	}
}

func TestCloseStatusErrors(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	cfg := f.config()
	cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
		res, err := f.Call(ctx, c)
		if err == nil && len(res.Ops) == 1 {
			switch res.Ops[0].Resop {
			case nfs4.OP_DESTROY_SESSION:
				res.Ops[0].OpdestroySession.Status = nfs4.NFS4ERR_BADSESSION
			case nfs4.OP_DESTROY_CLIENTID:
				res.Ops[0].OpdestroyClientid.Status = nfs4.NFS4ERR_CLIENTID_BUSY
			}
		}
		return res, err
	})
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Close(t.Context())
	if err == nil || !strings.Contains(err.Error(), "BADSESSION") || !strings.Contains(err.Error(), "CLIENTID_BUSY") {
		t.Errorf("Close error = %v", err)
	}
}

func TestCloseWakesWaiters(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		f.grant = 1
		release := make(chan struct{})
		f.hold = func(n int) {
			if n == 2 {
				<-release
			}
		}
		s, err := session.Create(t.Context(), f.config())
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = s.Do(t.Context(), putRoot()) }() // holds the only slot
		synctest.Wait()
		waiter := make(chan error, 1)
		go func() {
			_, err := s.Do(t.Context(), putRoot())
			waiter <- err
		}()
		synctest.Wait()
		_ = s.Close(t.Context())
		if err := <-waiter; !errors.Is(err, session.ErrClosed) {
			t.Errorf("waiter error = %v, want ErrClosed", err)
		}
		close(release)
	})
}

func TestLeaseRenewalWhenIdle(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		s, err := session.Create(t.Context(), f.config())
		if err != nil {
			t.Fatal(err)
		}
		s.SetLease(30 * time.Second) // renews after 10s idle
		s.SetLease(time.Hour)        // ignored
		base := len(f.calls())

		time.Sleep(9 * time.Second)
		synctest.Wait()
		if got := len(f.calls()) - base; got != 0 {
			t.Fatalf("%d renewals before the idle limit", got)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if got := len(f.calls()) - base; got != 1 {
			t.Fatalf("%d renewals after 11s idle, want 1", got)
		}
		f.mu.Lock()
		payload := f.payloadResults
		f.mu.Unlock()
		if payload != 0 {
			t.Errorf("renewal carried %d operations besides SEQUENCE", payload)
		}

		// Traffic counts as renewal: no extra SEQUENCE while the session is busy.
		base = len(f.calls())
		for range 5 {
			time.Sleep(4 * time.Second)
			mustDo(t, s)
		}
		if got := len(f.calls()) - base; got != 5 {
			t.Errorf("%d SEQUENCE calls for 5 requests over 20s, want 5 and no renewals", got)
		}
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		before := len(f.calls())
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := len(f.calls()); got != before {
			t.Errorf("renewal continued after Close")
		}
	})
}

func TestLeaseRenewalRecoversLostSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		var kill atomic.Bool
		f.failSeq = func(_ int, a *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
			if kill.Load() && a.Sessionid[0] == 1 {
				return nfs4.NFS4ERR_BADSESSION
			}
			return nfs4.NFS4_OK
		}
		s, err := session.Create(t.Context(), f.config())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close(t.Context()) //nolint:errcheck // test
		s.SetLease(30 * time.Second)
		first := s.SessionID()
		kill.Store(true)
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if s.SessionID() == first {
			t.Error("renewal did not replace the lost session")
		}
	})
}

func TestLeaseRenewalFailureIsLogged(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		var logs syncBuffer
		var fail atomic.Bool
		cfg := f.config()
		cfg.Logger = logx.New(slog.New(slog.NewTextHandler(&logs, nil)))
		cfg.CallTimeout = time.Second
		cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
			if fail.Load() {
				return nil, errLost
			}
			return f.Call(ctx, c)
		})
		s, err := session.Create(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		s.SetLease(30 * time.Second)
		fail.Store(true)
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if !strings.Contains(logs.String(), "lease renewal failed") {
			t.Errorf("failure not logged: %q", logs.String())
		}
		fail.Store(false)
		_ = s.Close(t.Context())
	})
}

func TestSetLeaseIgnoresNonPositive(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		s, err := session.Create(t.Context(), f.config())
		if err != nil {
			t.Fatal(err)
		}
		s.SetLease(0)
		base := len(f.calls())
		time.Sleep(time.Hour)
		synctest.Wait()
		if len(f.calls()) != base {
			t.Error("a renewal ran without a lease")
		}
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestCloseBoundedByCallTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake(t)
		var hang atomic.Bool
		cfg := f.config()
		cfg.CallTimeout = 2 * time.Second
		cfg.Caller = session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
			if hang.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return f.Call(ctx, c)
		})
		s, err := session.Create(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		hang.Store(true)
		start := time.Now()
		err = s.Close(t.Context())
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Close error = %v, want DeadlineExceeded", err)
		}
		if el := time.Since(start); el != 4*time.Second {
			t.Errorf("Close took %v, want 2s per destroy call", el)
		}
	})
}
