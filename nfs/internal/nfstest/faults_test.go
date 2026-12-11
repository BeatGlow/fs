package nfstest

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// fakeClock is a settable time source for Options.Clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_700_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func waitDone(t *testing.T, c *sunrpc.Client) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("connection still alive")
	}
}

func TestFaultDelayCompounds(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		f := new(Faults)
		e := newEnv(t, minor, testFS(), &Options{Faults: f})
		f.DelayCompounds(2)
		for i := range 2 {
			r := e.call(minor, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH})
			if r.Status != nfs4.NFS4ERR_DELAY || len(r.Resarray) != 0 {
				t.Errorf("compound %d: status %v, %d results", i, r.Status, len(r.Resarray))
			}
		}
		if r := e.do(opPutRoot()); r.Status != nfs4.NFS4_OK {
			t.Errorf("after the delays: %v", r.statuses())
		}
	})
}

func TestFaultDelayOp(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		f := new(Faults)
		e := newEnv(t, minor, testFS(), &Options{Faults: f})
		f.DelayOp(nfs4.OP_GETATTR, 1)
		r := e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_TYPE), opGetFH())
		if r.Status != nfs4.NFS4ERR_DELAY || len(r.Ops) != 2 || statusOf(r.Ops[0]) != nfs4.NFS4_OK || statusOf(r.Ops[1]) != nfs4.NFS4ERR_DELAY {
			t.Errorf("statuses %v, compound %v", r.statuses(), r.Status)
		}
		if r.Ops[1].Resop != nfs4.OP_GETATTR {
			t.Errorf("failed result carries opcode %v", r.Ops[1].Resop)
		}
		if r := e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_TYPE)); r.Status != nfs4.NFS4_OK {
			t.Errorf("second try: %v", r.statuses())
		}
	})
}

func TestFaultFailOp(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		f := new(Faults)
		e := newEnv(t, minor, testFS(), &Options{Faults: f})
		f.FailOp(nfs4.OP_GETATTR, nfs4.NFS4ERR_PERM, 1)
		r := e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_TYPE), opGetFH())
		if r.Status != nfs4.NFS4ERR_PERM || len(r.Ops) != 2 || statusOf(r.Ops[1]) != nfs4.NFS4ERR_PERM {
			t.Errorf("statuses %v, compound %v", r.statuses(), r.Status)
		}
		if r := e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_TYPE)); r.Status != nfs4.NFS4_OK {
			t.Errorf("second try: %v", r.statuses())
		}
	})
}

func TestFaultGrace(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		clk := newFakeClock()
		f := new(Faults)
		e := newEnv(t, minor, testFS(), &Options{Faults: f, Clock: clk.Now})
		fh := e.fh("hello.txt")
		f.Grace(5 * time.Second)
		open := func() nfs4.Nfsstat4 {
			claim := nfs4.OpenClaim4{Claim: nfs4.CLAIM_FH}
			ops := []nfs4.NfsArgop4{opPutFH(fh)}
			if minor == 0 {
				claim = nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("hello.txt")}
				ops = []nfs4.NfsArgop4{opPutFH(e.parentFH(fh))}
			}
			ops = append(ops, e.openArgs("g", nfs4.OPEN4_SHARE_ACCESS_READ, 0, claim))
			r := e.do(ops...)
			return statusOf(r.Ops[len(r.Ops)-1])
		}
		if st := open(); st != nfs4.NFS4ERR_GRACE {
			t.Errorf("OPEN in grace: %v", st)
		}
		if r := e.do(opPutFH(fh), opRead(anonymous, 0, 5)); statusOf(r.Ops[1]) != nfs4.NFS4ERR_GRACE {
			t.Errorf("READ in grace: %v", r.statuses())
		}
		if r := e.do(opPutFH(fh), opGetAttr(nfs4.FATTR4_SIZE), opAccess(1)); r.Status != nfs4.NFS4_OK {
			t.Errorf("GETATTR and ACCESS in grace: %v", r.statuses())
		}
		if minor == 0 {
			if r := e.call(0, renewOp(e.clientid)); r.Status != nfs4.NFS4_OK {
				t.Errorf("RENEW in grace: %v", r.Status)
			}
		}
		clk.Advance(4 * time.Second)
		e.srv.faults.Grace(0)
		e.ownerSeq["g"] = 0
		// ownerSeq moved with the failed attempt; start a fresh owner
		if st := openAs(e, minor, fh, "fresh"); st != nfs4.NFS4_OK {
			t.Errorf("OPEN after Grace(0): %v", st)
		}
		f.Grace(2 * time.Second)
		clk.Advance(3 * time.Second)
		if r := e.do(opPutFH(fh), opRead(anonymous, 0, 5)); r.Status != nfs4.NFS4_OK {
			t.Errorf("READ after the grace period ran out: %v", r.statuses())
		}
	})
}

func openAs(e *env, minor uint32, fh []byte, owner string) nfs4.Nfsstat4 {
	claim := nfs4.OpenClaim4{Claim: nfs4.CLAIM_FH}
	ops := []nfs4.NfsArgop4{opPutFH(fh)}
	if minor == 0 {
		claim = nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4(fhName(e, fh))}
		ops = []nfs4.NfsArgop4{opPutFH(e.parentFH(fh))}
	}
	ops = append(ops, e.openArgs(owner, nfs4.OPEN4_SHARE_ACCESS_READ, 0, claim))
	r := e.do(ops...)
	return statusOf(r.Ops[len(r.Ops)-1])
}

func TestFaultDropAfter(t *testing.T) {
	t.Parallel()
	call := func(c *sunrpc.Client) error {
		var res nfs4.COMPOUND4res
		return c.Call(context.Background(), procCompound, &nfs4.COMPOUND4args{}, &res)
	}
	t.Run("after two replies", func(t *testing.T) {
		t.Parallel()
		f := new(Faults)
		s := NewServer(t, testFS(), &Options{Faults: f})
		c := dialClient(t, s)
		f.DropAfter(2)
		for i := range 2 {
			if err := call(c); err != nil {
				t.Fatalf("call %d: %v", i, err)
			}
		}
		waitDone(t, c)
		if err := call(c); err == nil {
			t.Error("call on a dropped connection succeeded")
		}
		// a new connection works: the fault fired once
		if err := call(dialClient(t, s)); err != nil {
			t.Errorf("new connection: %v", err)
		}
	})
	t.Run("before answering", func(t *testing.T) {
		t.Parallel()
		f := new(Faults)
		s := NewServer(t, testFS(), &Options{Faults: f})
		c := dialClient(t, s)
		f.DropAfter(0)
		if err := call(c); err == nil {
			t.Error("dropped call was answered")
		}
		waitDone(t, c)
	})
	t.Run("disarmed", func(t *testing.T) {
		t.Parallel()
		f := new(Faults)
		s := NewServer(t, testFS(), &Options{Faults: f})
		c := dialClient(t, s)
		f.DropAfter(1)
		f.DropAfter(-1)
		for range 3 {
			if err := call(c); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestFaultDelayReplies(t *testing.T) {
	t.Parallel()
	// In a bubble the clock only moves for the delay timer, so a reply takes
	// exactly the delay, and no time at all with the delay off.
	synctest.Test(t, func(t *testing.T) {
		f := new(Faults)
		e := newEnv(t, 0, testFS(), &Options{Faults: f, Memory: true})
		const delay = 500 * time.Millisecond
		f.DelayReplies(delay)
		start := time.Now()
		e.do(opPutRoot())
		if d := time.Since(start); d != delay {
			t.Errorf("reply after %v, want %v", d, delay)
		}
		f.DelayReplies(0)
		start = time.Now()
		e.do(opPutRoot())
		if d := time.Since(start); d != 0 {
			t.Errorf("reply after %v with the delay off", d)
		}
	})
}

func TestFaultDelayedReplyDoesNotBlockClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := new(Faults)
		s := NewServer(t, testFS(), &Options{Faults: f, Memory: true})
		c := dialClient(t, s)
		f.DelayReplies(time.Hour)
		errc := make(chan error, 1)
		go func() {
			var res nfs4.COMPOUND4res
			errc <- c.Call(context.Background(), procCompound, &nfs4.COMPOUND4args{}, &res)
		}()
		// Everything is blocked now: the client on its reply, the server on
		// the delay timer.
		synctest.Wait()
		if s.Stats().Compounds == 0 {
			t.Fatal("call never arrived")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-errc; err == nil {
			t.Error("call succeeded although the server closed during the delay")
		}
	})
}

func TestFaultTruncatedReply(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	s := NewServer(t, testFS(), &Options{Faults: f})
	c := dialClient(t, s)
	f.TruncateReplies(1)
	var res nfs4.COMPOUND4res
	err := c.Call(context.Background(), procCompound, &nfs4.COMPOUND4args{Tag: nfs4.Utf8strCs("some tag long enough")}, &res)
	if err == nil {
		t.Fatal("truncated reply was accepted")
	}
	waitDone(t, c)
	if !errors.Is(c.Err(), io.ErrUnexpectedEOF) {
		t.Errorf("client error = %v, want unexpected EOF", c.Err())
	}
}

func TestFaultOversizedReply(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	s := NewServer(t, testFS(), &Options{Faults: f})
	c := dialClient(t, s)
	f.OversizeReplies(1)
	var res nfs4.COMPOUND4res
	err := c.Call(context.Background(), procCompound, &nfs4.COMPOUND4args{}, &res)
	if !errors.Is(err, sunrpc.ErrRecordTooLarge) {
		t.Errorf("err = %v, want ErrRecordTooLarge", err)
	}
	waitDone(t, c)
}

func TestFaultWrongXID(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := new(Faults)
		s := NewServer(t, testFS(), &Options{Faults: f, Memory: true})
		c := dialClient(t, s)
		f.WrongXID(1)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		var res nfs4.COMPOUND4res
		if err := c.Call(ctx, procCompound, &nfs4.COMPOUND4args{}, &res); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("call with a misnumbered reply: %v, want a timeout", err)
		}
		// the connection stays usable: the stray reply was dropped
		if err := c.Call(context.Background(), procCompound, &nfs4.COMPOUND4args{}, &res); err != nil {
			t.Errorf("next call: %v", err)
		}
	})
}

func TestFaultBadSessionOnce(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		f := new(Faults)
		e := newEnv(t, minor, testFS(), &Options{Faults: f})
		f.BadSessionOnce()
		r := e.call(minor, e.sequence(0, 1, false), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH})
		if r.Status != nfs4.NFS4ERR_BADSESSION {
			t.Fatalf("status %v", r.Status)
		}
		// the session is intact and the slot was not used
		if r := e.call(minor, e.sequence(0, 1, false), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH}); r.Status != nfs4.NFS4_OK {
			t.Errorf("second try: %v", r.Status)
		}
	})
}

func TestFaultStaleClientIDOnce(t *testing.T) {
	t.Parallel()
	t.Run("v4.0", func(t *testing.T) {
		t.Parallel()
		f := new(Faults)
		e := newEnv(t, 0, testFS(), &Options{Faults: f})
		dir := e.fh()
		tests := []struct {
			name string
			run  func() nfs4.Nfsstat4
		}{
			{"RENEW", func() nfs4.Nfsstat4 { return e.call(0, renewOp(e.clientid)).Status }},
			{"SETCLIENTID_CONFIRM", func() nfs4.Nfsstat4 {
				r := e.call(0, setClientIDOp([8]byte{5}, "fault"))
				ok := r.Resarray[0].Opsetclientid.Resok4
				return e.call(0, confirmOp(ok.Clientid, ok.SetclientidConfirm)).Status
			}},
			{"OPEN", func() nfs4.Nfsstat4 {
				return statusOf(e.open40(dir, "hello.txt", "stale", nfs4.OPEN4_SHARE_ACCESS_READ, 0).Resarray[1])
			}},
		}
		for _, tt := range tests {
			f.StaleClientIDOnce()
			if st := tt.run(); st != nfs4.NFS4ERR_STALE_CLIENTID {
				t.Errorf("%s: %v, want STALE_CLIENTID", tt.name, st)
			}
		}
		// OPEN consumed seqid 1 for owner "stale" without effect, so retry with the next
		if st := tests[0].run(); st != nfs4.NFS4_OK {
			t.Errorf("after the fault: %v", st)
		}
	})
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		f := new(Faults)
		e := newBare(t, testFS(), &Options{Faults: f})
		e.minor = minor
		f.StaleClientIDOnce()
		if r := e.call(minor, exchangeIDOp([8]byte{1}, "c", 0)); statusOf(r.Resarray[0]) != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("EXCHANGE_ID: %v", r.Status)
		}
		x := e.exchangeID("c", [8]byte{1})
		f.StaleClientIDOnce()
		if r := e.call(minor, e.createSessionArgs(x.Clientid, uint32(x.Sequenceid))); r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("CREATE_SESSION: %v", r.Status)
		}
		e.mustOK(e.call(minor, e.createSessionArgs(x.Clientid, uint32(x.Sequenceid))))
		f.StaleClientIDOnce()
		if r := e.call(minor, &nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_CLIENTID, OpdestroyClientid: &nfs4.DESTROYCLIENTID4args{Clientid: x.Clientid}}); r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("DESTROY_CLIENTID: %v", r.Status)
		}
	})
}

func TestFaultExpiredOnce(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		f := new(Faults)
		e := newEnv(t, minor, testFS(), &Options{Faults: f})
		fh := e.fh("hello.txt")
		sid := e.openRead(fh, "o")
		f.ExpiredOnce()
		if r := e.do(opPutFH(fh), opRead(sid, 0, 5)); statusOf(r.Ops[1]) != nfs4.NFS4ERR_EXPIRED {
			t.Errorf("READ: %v", r.statuses())
		}
		if r := e.do(opPutFH(fh), opRead(sid, 0, 5)); r.Status != nfs4.NFS4_OK {
			t.Errorf("READ again: %v", r.statuses())
		}
		if minor == 0 {
			f.ExpiredOnce()
			if st := e.call(0, renewOp(e.clientid)).Status; st != nfs4.NFS4ERR_EXPIRED {
				t.Errorf("RENEW: %v", st)
			}
			f.ExpiredOnce()
			if st := statusOf(e.open40(e.fh(), "hello.txt", "x", nfs4.OPEN4_SHARE_ACCESS_READ, 0).Resarray[1]); st != nfs4.NFS4ERR_EXPIRED {
				t.Errorf("OPEN: %v", st)
			}
		}
	})
}

func TestFaultRejectMinor(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		f := new(Faults)
		e := newEnv(t, minor, testFS(), &Options{Faults: f})
		f.RejectMinor(minor, 2)
		for range 2 {
			r := e.callTag(minor, "tg", &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH})
			if r.Status != nfs4.NFS4ERR_MINOR_VERS_MISMATCH || len(r.Resarray) != 0 || string(r.Tag) != "tg" {
				t.Errorf("status %v, %d results, tag %q", r.Status, len(r.Resarray), r.Tag)
			}
		}
		if r := e.do(opPutRoot()); r.Status != nfs4.NFS4_OK {
			t.Errorf("after the rejections: %v", r.statuses())
		}
	})
}
