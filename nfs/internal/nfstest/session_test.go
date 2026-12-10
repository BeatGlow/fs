package nfstest

import (
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

var sessionMinors = []uint32{1, 2}

func forSessionMinors(t *testing.T, fn func(t *testing.T, minor uint32)) {
	t.Helper()
	for _, m := range sessionMinors {
		t.Run(fmt.Sprintf("v4.%d", m), func(t *testing.T) {
			t.Parallel()
			fn(t, m)
		})
	}
}

func exchangeIDOp(verf [8]byte, id string, flags uint32) *nfs4.NfsArgop4 {
	return &nfs4.NfsArgop4{Argop: nfs4.OP_EXCHANGE_ID, OpexchangeId: &nfs4.EXCHANGEID4args{
		Clientowner:  nfs4.ClientOwner4{Verifier: verf, Ownerid: []byte(id)},
		Flags:        flags,
		StateProtect: nfs4.StateProtect4A{How: nfs4.SP4_NONE},
	}}
}

func TestExchangeID(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newBare(t, testFS(), nil)
		e.minor = minor
		v1, v2 := [8]byte{1}, [8]byte{2}
		exch := func(verf [8]byte, id string, flags uint32) *nfs4.COMPOUND4res {
			return e.call(minor, exchangeIDOp(verf, id, flags))
		}
		first := exch(v1, "client", 0)
		e.mustOK(first)
		a := first.Resarray[0].OpexchangeId.Resok4
		if a.Flags&nfs4.EXCHGID4_FLAG_CONFIRMED_R != 0 || a.Flags&nfs4.EXCHGID4_FLAG_USE_NON_PNFS == 0 ||
			a.Sequenceid != 1 || a.StateProtect.How != nfs4.SP4_NONE || len(a.ServerScope) == 0 || len(a.ServerOwner.MajorId) == 0 {
			t.Errorf("first EXCHANGE_ID: %+v", a)
		}
		// before CREATE_SESSION, a repeat replaces the unconfirmed record
		b := exch(v1, "client", 0).Resarray[0].OpexchangeId.Resok4
		if b.Clientid == a.Clientid {
			t.Error("unconfirmed record kept its client ID")
		}
		if r := e.call(minor, e.createSessionArgs(a.Clientid, 1)); r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("CREATE_SESSION on the replaced client ID: %v", r.Status)
		}
		cs := e.call(minor, e.createSessionArgs(b.Clientid, uint32(b.Sequenceid)))
		e.mustOK(cs)
		e.sid = cs.Resarray[0].OpcreateSession.Resok4.Sessionid

		// confirmed, same verifier: the same client, now marked confirmed
		c := exch(v1, "client", 0).Resarray[0].OpexchangeId.Resok4
		if c.Clientid != b.Clientid || c.Flags&nfs4.EXCHGID4_FLAG_CONFIRMED_R == 0 || c.Sequenceid != 2 {
			t.Errorf("repeat after confirmation: %+v", c)
		}
		// confirmed, different verifier: a new client that replaces the old one on CREATE_SESSION
		d := exch(v2, "client", 0).Resarray[0].OpexchangeId.Resok4
		if d.Clientid == b.Clientid || d.Flags&nfs4.EXCHGID4_FLAG_CONFIRMED_R != 0 {
			t.Errorf("restarted client: %+v", d)
		}
		e.nextSeq = 0
		if r := e.do(opPutRoot()); r.Status != nfs4.NFS4_OK {
			t.Errorf("old session before the new client is confirmed: %v", r.statuses())
		}
		cs2 := e.call(minor, e.createSessionArgs(d.Clientid, uint32(d.Sequenceid)))
		e.mustOK(cs2)
		oldSid := e.sid
		e.sid = cs2.Resarray[0].OpcreateSession.Resok4.Sessionid
		if r := e.call(minor, &nfs4.NfsArgop4{Argop: nfs4.OP_SEQUENCE, Opsequence: &nfs4.SEQUENCE4args{Sessionid: oldSid, Sequenceid: 2}}); r.Status != nfs4.NFS4ERR_BADSESSION {
			t.Errorf("old session after the restarted client is confirmed: %v", r.Status)
		}

		tests := []struct {
			name  string
			op    *nfs4.NfsArgop4
			extra bool
			want  nfs4.Nfsstat4
		}{
			{"unknown flag", exchangeIDOp(v1, "x", 0x4), false, nfs4.NFS4ERR_INVAL},
			{"server flag from client", exchangeIDOp(v1, "x", nfs4.EXCHGID4_FLAG_CONFIRMED_R), false, nfs4.NFS4ERR_INVAL},
			{"update without a record", exchangeIDOp(v1, "nobody", nfs4.EXCHGID4_FLAG_UPD_CONFIRMED_REC_A), false, nfs4.NFS4ERR_NOENT},
			{"update with another verifier", exchangeIDOp(v1, "client", nfs4.EXCHGID4_FLAG_UPD_CONFIRMED_REC_A), false, nfs4.NFS4ERR_NOT_SAME},
			{"update", exchangeIDOp(v2, "client", nfs4.EXCHGID4_FLAG_UPD_CONFIRMED_REC_A), false, nfs4.NFS4_OK},
			{"machine credentials", &nfs4.NfsArgop4{Argop: nfs4.OP_EXCHANGE_ID, OpexchangeId: &nfs4.EXCHANGEID4args{
				Clientowner:  nfs4.ClientOwner4{Ownerid: []byte("m")},
				StateProtect: nfs4.StateProtect4A{How: nfs4.SP4_MACH_CRED, MachOps: &nfs4.StateProtectOps4{}},
			}}, false, nfs4.NFS4ERR_INVAL},
			{"not the only operation", exchangeIDOp(v1, "y", 0), true, nfs4.NFS4ERR_NOT_ONLY_OP},
		}
		for _, tt := range tests {
			ops := []*nfs4.NfsArgop4{tt.op}
			if tt.extra {
				ops = append(ops, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH})
			}
			r := e.call(minor, ops...)
			if got := statusOf(r.Resarray[0]); got != tt.want {
				t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
			}
		}
	})
}

func TestExchangeIDNotIn40(t *testing.T) {
	t.Parallel()
	e := newBare(t, testFS(), nil)
	r := e.call(0, exchangeIDOp([8]byte{}, "x", 0))
	if r.Status != nfs4.NFS4ERR_OP_ILLEGAL || r.Resarray[0].Resop != nfs4.OP_ILLEGAL {
		t.Errorf("EXCHANGE_ID in 4.0: %v", r.Status)
	}
}

func TestCreateSession(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newBare(t, testFS(), &Options{MaxRead: 8192, MaxSlots: 4})
		e.minor = minor
		x := e.exchangeID("c", [8]byte{1})
		cid, seq := x.Clientid, uint32(x.Sequenceid)

		if r := e.call(minor, e.createSessionArgs(nfs4.Clientid4(777), 1)); r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("unknown client: %v", r.Status)
		}
		if r := e.call(minor, e.createSessionArgs(cid, seq+5)); r.Status != nfs4.NFS4ERR_SEQ_MISORDERED {
			t.Errorf("wrong sequence: %v", r.Status)
		}
		small := e.createSessionArgs(cid, seq)
		small.OpcreateSession.ForeChanAttrs.Maxresponsesize = 100
		if r := e.call(minor, small); r.Status != nfs4.NFS4ERR_TOOSMALL {
			t.Errorf("tiny response size: %v", r.Status)
		}
		noSlots := e.createSessionArgs(cid, seq)
		noSlots.OpcreateSession.ForeChanAttrs.Maxrequests = 0
		if r := e.call(minor, noSlots); r.Status != nfs4.NFS4ERR_TOOSMALL {
			t.Errorf("no slots: %v", r.Status)
		}

		good := e.call(minor, e.createSessionArgs(cid, seq))
		e.mustOK(good)
		ok := good.Resarray[0].OpcreateSession.Resok4
		fore := ok.ForeChanAttrs
		if fore.Maxrequests != 4 || fore.Maxresponsesize != 8192+replyHeadroom || fore.Maxoperations != maxOperations ||
			fore.MaxresponsesizeCached != maxCachedReply || fore.Maxrequestsize != 1<<20 || ok.Sequence != nfs4.Sequenceid4(seq) {
			t.Errorf("negotiated attributes %+v", fore)
		}
		if st := e.srv.Stats(); st.Sessions != 1 || st.Clients != 1 {
			t.Errorf("stats %+v", st)
		}
		// a retry of the same CREATE_SESSION returns the same session
		retry := e.call(minor, e.createSessionArgs(cid, seq))
		e.mustOK(retry)
		if got := retry.Resarray[0].OpcreateSession.Resok4; got.Sessionid != ok.Sessionid || !reflect.DeepEqual(got.ForeChanAttrs, fore) {
			t.Errorf("retry created another session: %+v", got)
		}
		if st := e.srv.Stats(); st.Sessions != 1 {
			t.Errorf("%d sessions after a retry", st.Sessions)
		}
		// the next CREATE_SESSION adds a session
		next := e.call(minor, e.createSessionArgs(cid, seq+1))
		e.mustOK(next)
		if next.Resarray[0].OpcreateSession.Resok4.Sessionid == ok.Sessionid {
			t.Error("second session has the first one's ID")
		}
		if st := e.srv.Stats(); st.Sessions != 2 {
			t.Errorf("%d sessions", st.Sessions)
		}
		// not the only operation
		r := e.call(minor, e.createSessionArgs(cid, seq+2), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH})
		if statusOf(r.Resarray[0]) != nfs4.NFS4ERR_NOT_ONLY_OP {
			t.Errorf("CREATE_SESSION with other operations: %v", r.Status)
		}
	})
}

func TestSequenceRules(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), &Options{MaxSlots: 4})
		getfh := func() *nfs4.NfsArgop4 { return &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH} }
		seqStatus := func(r *nfs4.COMPOUND4res) nfs4.Nfsstat4 { return statusOf(r.Resarray[0]) }

		t.Run("first use of a slot", func(t *testing.T) {
			r := e.call(minor, e.sequence(0, 1, false), getfh())
			e.mustOK(r)
			sr := r.Resarray[0].Opsequence.Resok4
			if sr.Sessionid != e.sid || sr.Sequenceid != 1 || sr.Slotid != 0 || sr.HighestSlotid != 3 || sr.TargetHighestSlotid != 3 {
				t.Errorf("SEQUENCE result %+v", sr)
			}
		})
		t.Run("sequence ids per slot", func(t *testing.T) {
			e.mustOK(e.call(minor, e.sequence(1, 1, false), getfh()))
			e.mustOK(e.call(minor, e.sequence(1, 2, false), getfh()))
			e.mustOK(e.call(minor, e.sequence(0, 2, false), getfh()))
			if st := seqStatus(e.call(minor, e.sequence(2, 2, false), getfh())); st != nfs4.NFS4ERR_SEQ_MISORDERED {
				t.Errorf("slot 2 starting at 2: %v", st)
			}
			if st := seqStatus(e.call(minor, e.sequence(2, 0, false), getfh())); st != nfs4.NFS4ERR_SEQ_MISORDERED {
				t.Errorf("slot 2 at 0: %v", st)
			}
			if st := seqStatus(e.call(minor, e.sequence(0, 9, false), getfh())); st != nfs4.NFS4ERR_SEQ_MISORDERED {
				t.Errorf("slot 0 skipping ahead: %v", st)
			}
		})
		t.Run("bad slots", func(t *testing.T) {
			if st := seqStatus(e.call(minor, e.sequence(4, 1, false), getfh())); st != nfs4.NFS4ERR_BADSLOT {
				t.Errorf("slot 4 of 4: %v", st)
			}
			hi := e.sequence(0, 3, false)
			hi.Opsequence.HighestSlotid = 9
			if st := seqStatus(e.call(minor, hi, getfh())); st != nfs4.NFS4ERR_BAD_HIGH_SLOT {
				t.Errorf("highest slot 9: %v", st)
			}
			lo := e.sequence(2, 3, false)
			lo.Opsequence.HighestSlotid = 1
			if st := seqStatus(e.call(minor, lo, getfh())); st != nfs4.NFS4ERR_BAD_HIGH_SLOT {
				t.Errorf("highest below slot: %v", st)
			}
		})
		t.Run("bad session", func(t *testing.T) {
			bad := e.sequence(0, 1, false)
			bad.Opsequence.Sessionid[0] ^= 0xff
			if st := seqStatus(e.call(minor, bad, getfh())); st != nfs4.NFS4ERR_BADSESSION {
				t.Errorf("unknown session: %v", st)
			}
		})
		t.Run("position and gating", func(t *testing.T) {
			r := e.call(minor, getfh(), e.sequence(3, 1, false))
			if statusOf(r.Resarray[0]) != nfs4.NFS4ERR_OP_NOT_IN_SESSION || len(r.Resarray) != 1 {
				t.Errorf("operation before SEQUENCE: %v", r.Status)
			}
			r = e.call(minor, e.sequence(3, 1, false), e.sequence(3, 2, false))
			if r.Status != nfs4.NFS4ERR_SEQUENCE_POS || statusOf(r.Resarray[1]) != nfs4.NFS4ERR_SEQUENCE_POS {
				t.Errorf("SEQUENCE in position 1: %v", r.Status)
			}
			// that compound did use slot 3's first sequence id, which stays valid
			e.mustOK(e.call(minor, e.sequence(3, 2, false), getfh()))
		})
		t.Run("replay", func(t *testing.T) {
			before := e.srv.Stats().Ops[nfs4.OP_GETATTR]
			ops := func(seq uint32, cache bool) []*nfs4.NfsArgop4 {
				return []*nfs4.NfsArgop4{e.sequence(0, seq, cache), getfh(), {Argop: nfs4.OP_GETATTR, Opgetattr: &nfs4.GETATTR4args{Request: bitmap(nfs4.FATTR4_SIZE)}}}
			}
			first := e.call(minor, ops(3, true)...)
			e.mustOK(first)
			second := e.call(minor, ops(3, true)...)
			e.mustOK(second)
			if fmt.Sprint(first.Resarray[2].Opgetattr.Resok4) != fmt.Sprint(second.Resarray[2].Opgetattr.Resok4) {
				t.Error("replayed reply differs")
			}
			if got := e.srv.Stats().Ops[nfs4.OP_GETATTR] - before; got != 1 {
				t.Errorf("GETATTR executed %d times, want once", got)
			}
			// the same sequence id with different operations is a false retry
			other := e.call(minor, e.sequence(0, 3, true), getfh())
			if st := seqStatus(other); st != nfs4.NFS4ERR_SEQ_FALSE_RETRY {
				t.Errorf("same seqid, other request: %v", st)
			}
			// an uncached reply cannot be replayed
			e.mustOK(e.call(minor, ops(4, false)...))
			if st := seqStatus(e.call(minor, ops(4, false)...)); st != nfs4.NFS4ERR_RETRY_UNCACHED_REP {
				t.Errorf("replay of an uncached reply: %v", st)
			}
			// the slot still moves on
			e.mustOK(e.call(minor, ops(5, false)...))
		})
		t.Run("failed compound is still cached", func(t *testing.T) {
			bad := []*nfs4.NfsArgop4{e.sequence(1, 3, true), {Argop: nfs4.OP_LOOKUP, Oplookup: &nfs4.LOOKUP4args{Objname: nfs4.Component4("x")}}}
			first := e.call(minor, bad...)
			second := e.call(minor, bad...)
			if first.Status != nfs4.NFS4ERR_NOFILEHANDLE || second.Status != first.Status {
				t.Errorf("statuses %v %v", first.Status, second.Status)
			}
		})
	})
}

func TestSessionLimits(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), &Options{MaxRead: 4096})
		fh, many, big := e.fh("hello.txt"), e.fh("many"), e.fh("big.bin")
		// a second session with tight limits, used from here on
		args := e.createSessionArgs(nfs4.Clientid4(e.clientid), 2)
		args.OpcreateSession.ForeChanAttrs.Maxoperations = 4
		args.OpcreateSession.ForeChanAttrs.Maxrequestsize = 2048
		args.OpcreateSession.ForeChanAttrs.Maxresponsesize = 2048
		args.OpcreateSession.ForeChanAttrs.MaxresponsesizeCached = 128
		r := e.call(minor, args)
		e.mustOK(r)
		e.sid, e.nextSeq = r.Resarray[0].OpcreateSession.Resok4.Sessionid, 0

		t.Run("too many operations", func(t *testing.T) {
			e.nextSeq++
			put := &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH}
			r := e.call(minor, e.sequence(0, e.nextSeq, false), put, put, put, put, put)
			if statusOf(r.Resarray[0]) != nfs4.NFS4ERR_TOO_MANY_OPS {
				t.Errorf("status %v", r.Status)
			}
			e.nextSeq-- // a rejected SEQUENCE does not use the slot
		})
		t.Run("request too big", func(t *testing.T) {
			e.nextSeq++
			name := nfs4.Component4(repeat('n', 3000))
			r := e.call(minor, e.sequence(0, e.nextSeq, false), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH}, &nfs4.NfsArgop4{Argop: nfs4.OP_LOOKUP, Oplookup: &nfs4.LOOKUP4args{Objname: name}})
			if statusOf(r.Resarray[0]) != nfs4.NFS4ERR_REQ_TOO_BIG {
				t.Errorf("status %v", r.Status)
			}
			e.nextSeq--
		})
		t.Run("reply too big", func(t *testing.T) {
			e.nextSeq++
			r := e.call(minor, e.sequence(0, e.nextSeq, false), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: many}},
				&nfs4.NfsArgop4{Argop: nfs4.OP_READDIR, Opreaddir: &nfs4.READDIR4args{Dircount: 1 << 16, Maxcount: 1 << 16, AttrRequest: bitmap(nfs4.FATTR4_TYPE)}})
			if r.Status != nfs4.NFS4ERR_REP_TOO_BIG || statusOf(r.Resarray[2]) != nfs4.NFS4ERR_REP_TOO_BIG {
				t.Errorf("status %v", r.Status)
			}
		})
		t.Run("reply too big to cache", func(t *testing.T) {
			e.nextSeq++
			r := e.call(minor, e.sequence(0, e.nextSeq, true), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: fh}},
				&nfs4.NfsArgop4{Argop: nfs4.OP_GETATTR, Opgetattr: &nfs4.GETATTR4args{Request: bitmap(nfs4.FATTR4_SUPPORTED_ATTRS, nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_OWNER, nfs4.FATTR4_TIME_MODIFY, nfs4.FATTR4_TIME_ACCESS)}})
			if r.Status != nfs4.NFS4ERR_REP_TOO_BIG_TO_CACHE {
				t.Errorf("status %v", r.Status)
			}
			// the same reply without caching is fine
			e.nextSeq++
			r = e.call(minor, e.sequence(0, e.nextSeq, false), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: fh}},
				&nfs4.NfsArgop4{Argop: nfs4.OP_GETATTR, Opgetattr: &nfs4.GETATTR4args{Request: bitmap(nfs4.FATTR4_SUPPORTED_ATTRS, nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_OWNER, nfs4.FATTR4_TIME_MODIFY, nfs4.FATTR4_TIME_ACCESS)}})
			e.mustOK(r)
		})
		t.Run("READ fits the negotiated response size", func(t *testing.T) {
			e.nextSeq++
			r := e.call(minor, e.sequence(0, e.nextSeq, false), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: big}}, opReadPtr(0, 4096))
			e.mustOK(r)
			if n := len(r.Resarray[2].Opread.Resok4.Data); n != 2048-readHeadroom {
				t.Errorf("READ returned %d bytes, want %d", n, 2048-readHeadroom)
			}
		})
	})
}

func opReadPtr(off uint64, n uint32) *nfs4.NfsArgop4 {
	op := opRead(anonymous, off, n)
	return &op
}

func TestDestroySession(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		destroy := func(id nfs4.Sessionid4) *nfs4.NfsArgop4 {
			return &nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_SESSION, OpdestroySession: &nfs4.DESTROYSESSION4args{Sessionid: id}}
		}
		// a second session to destroy from the first
		cs := e.call(minor, e.createSessionArgs(nfs4.Clientid4(e.clientid), 2))
		e.mustOK(cs)
		other := cs.Resarray[0].OpcreateSession.Resok4.Sessionid

		if r := e.call(minor, destroy(nfs4.Sessionid4{1})); r.Status != nfs4.NFS4ERR_BADSESSION {
			t.Errorf("unknown session: %v", r.Status)
		}
		r := e.call(minor, destroy(other), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH})
		if statusOf(r.Resarray[0]) != nfs4.NFS4ERR_NOT_ONLY_OP {
			t.Errorf("DESTROY_SESSION with company: %v", r.Status)
		}
		e.nextSeq++
		r = e.call(minor, e.sequence(0, e.nextSeq, true), destroy(other))
		e.mustOK(r)
		if st := e.srv.Stats(); st.Sessions != 1 {
			t.Errorf("%d sessions after destroying one", st.Sessions)
		}
		if r := e.call(minor, &nfs4.NfsArgop4{Argop: nfs4.OP_SEQUENCE, Opsequence: &nfs4.SEQUENCE4args{Sessionid: other, Sequenceid: 1}}); r.Status != nfs4.NFS4ERR_BADSESSION {
			t.Errorf("use after destroy: %v", r.Status)
		}
		// destroying the session the compound runs on works and is not cached
		e.nextSeq++
		r = e.call(minor, e.sequence(0, e.nextSeq, true), destroy(e.sid))
		e.mustOK(r)
		if st := e.srv.Stats(); st.Sessions != 0 || st.Clients != 1 {
			t.Errorf("stats %+v: the client must outlive its sessions", st)
		}
		if r := e.call(minor, e.sequence(0, e.nextSeq, true), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH}); r.Status != nfs4.NFS4ERR_BADSESSION {
			t.Errorf("replay on a destroyed session: %v", r.Status)
		}
		// a bare DESTROY_SESSION also works, as the only operation, on a fresh session
		cs = e.call(minor, e.createSessionArgs(nfs4.Clientid4(e.clientid), 3))
		e.mustOK(cs)
		e.mustOK(e.call(minor, destroy(cs.Resarray[0].OpcreateSession.Resok4.Sessionid)))
	})
}

func TestDestroyClientID(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		destroy := func(id uint64) *nfs4.NfsArgop4 {
			return &nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_CLIENTID, OpdestroyClientid: &nfs4.DESTROYCLIENTID4args{Clientid: nfs4.Clientid4(id)}}
		}
		if r := e.call(minor, destroy(9999)); r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("unknown client: %v", r.Status)
		}
		if r := e.call(minor, destroy(e.clientid)); r.Status != nfs4.NFS4ERR_CLIENTID_BUSY {
			t.Errorf("client with a session: %v", r.Status)
		}
	})
}

// destroyOwnSession is DESTROY_SESSION for the environment's session, used
// to leave a client with an open but no session.
func destroyOwnSession(e *env) *nfs4.NfsArgop4 {
	return &nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_SESSION, OpdestroySession: &nfs4.DESTROYSESSION4args{Sessionid: e.sid}}
}

func TestDestroyClientIDWithOpens(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		fh := e.fh("hello.txt")
		sid := e.openRead(fh, "o")
		e.nextSeq++
		e.mustOK(e.call(minor, e.sequence(0, e.nextSeq, false), destroyOwnSession(e)))
		destroy := &nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_CLIENTID, OpdestroyClientid: &nfs4.DESTROYCLIENTID4args{Clientid: nfs4.Clientid4(e.clientid)}}
		if r := e.call(minor, destroy); r.Status != nfs4.NFS4ERR_CLIENTID_BUSY {
			t.Errorf("client with an open: %v", r.Status)
		}
		// a new session of the client closes the open, then the client can go
		cs := e.call(minor, e.createSessionArgs(nfs4.Clientid4(e.clientid), 2))
		e.mustOK(cs)
		e.sid, e.nextSeq = cs.Resarray[0].OpcreateSession.Resok4.Sessionid, 0
		closeOp := nfs4.NfsArgop4{Argop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4args{OpenStateid: sid}}
		if r := e.do(opPutFH(fh), closeOp); r.Status != nfs4.NFS4_OK {
			t.Fatalf("CLOSE: %v", r.statuses())
		}
		e.nextSeq++
		e.mustOK(e.call(minor, e.sequence(0, e.nextSeq, false), destroyOwnSession(e)))
		e.mustOK(e.call(minor, destroy))
		if st := e.srv.Stats(); st.Clients != 0 {
			t.Errorf("stats %+v", st)
		}
		if r := e.call(minor, destroy); r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("destroying twice: %v", r.Status)
		}
	})
}

func TestReclaimComplete(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		rc := func(oneFS bool) nfs4.NfsArgop4 {
			return nfs4.NfsArgop4{Argop: nfs4.OP_RECLAIM_COMPLETE, OpreclaimComplete: &nfs4.RECLAIMCOMPLETE4args{OneFs: oneFS}}
		}
		if r := e.do(rc(true)); statusOf(r.Ops[0]) != nfs4.NFS4ERR_NOFILEHANDLE {
			t.Errorf("one_fs without a filehandle: %v", r.statuses())
		}
		if r := e.do(opPutRoot(), rc(true)); r.Status != nfs4.NFS4_OK {
			t.Errorf("one_fs: %v", r.statuses())
		}
		if r := e.do(rc(false)); r.Status != nfs4.NFS4_OK {
			t.Errorf("global: %v", r.statuses())
		}
		if r := e.do(rc(false)); statusOf(r.Ops[0]) != nfs4.NFS4ERR_COMPLETE_ALREADY {
			t.Errorf("repeat: %v", r.statuses())
		}
		// without a session the operation is refused
		if r := e.call(minor, &[]nfs4.NfsArgop4{rc(false)}[0]); r.Status != nfs4.NFS4ERR_OP_NOT_IN_SESSION {
			t.Errorf("outside a session: %v", r.Status)
		}
	})
}

func TestBindConnToSession(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		bind := func(sid nfs4.Sessionid4, dir nfs4.ChannelDirFromClient4, rdma bool) *nfs4.COMPOUND4res {
			return e.call(minor, &nfs4.NfsArgop4{Argop: nfs4.OP_BIND_CONN_TO_SESSION, OpbindConnToSession: &nfs4.BINDCONNTOSESSION4args{Sessid: sid, Dir: dir, UseConnInRdmaMode: rdma}})
		}
		for _, dir := range []nfs4.ChannelDirFromClient4{nfs4.CDFC4_FORE, nfs4.CDFC4_FORE_OR_BOTH} {
			r := bind(e.sid, dir, false)
			e.mustOK(r)
			if got := r.Resarray[0].OpbindConnToSession.Resok4; got.Dir != nfs4.CDFS4_FORE || got.Sessid != e.sid || got.UseConnInRdmaMode {
				t.Errorf("dir %v: %+v", dir, got)
			}
		}
		tests := []struct {
			name string
			r    *nfs4.COMPOUND4res
			want nfs4.Nfsstat4
		}{
			{"unknown session", bind(nfs4.Sessionid4{3}, nfs4.CDFC4_FORE, false), nfs4.NFS4ERR_BADSESSION},
			{"backchannel", bind(e.sid, nfs4.CDFC4_BACK, false), nfs4.NFS4ERR_INVAL},
			{"back or both", bind(e.sid, nfs4.CDFC4_BACK_OR_BOTH, false), nfs4.NFS4ERR_INVAL},
			{"rdma", bind(e.sid, nfs4.CDFC4_FORE, true), nfs4.NFS4ERR_INVAL},
		}
		for _, tt := range tests {
			if tt.r.Status != tt.want {
				t.Errorf("%s: %v, want %v", tt.name, tt.r.Status, tt.want)
			}
		}
	})
}

func TestTestAndFreeStateid(t *testing.T) {
	t.Parallel()
	forSessionMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		fh := e.fh("hello.txt")
		sid := e.openRead(fh, "o")
		stale := nfs4.Stateid4{Seqid: 1, Other: [12]byte{9}}
		future := sid
		future.Seqid += 3
		r := e.do(nfs4.NfsArgop4{Argop: nfs4.OP_TEST_STATEID, OptestStateid: &nfs4.TESTSTATEID4args{
			Stateids: []nfs4.Stateid4{sid, stale, anonymous, future},
		}})
		e.mustOK(&nfs4.COMPOUND4res{Status: r.Status})
		got := r.Ops[0].OptestStateid.Resok4.StatusCodes
		want := []nfs4.Nfsstat4{nfs4.NFS4_OK, nfs4.NFS4ERR_STALE_STATEID, nfs4.NFS4ERR_BAD_STATEID, nfs4.NFS4ERR_BAD_STATEID}
		if !slices.Equal(got, want) {
			t.Errorf("codes %v, want %v", got, want)
		}
		free := func(s nfs4.Stateid4) nfs4.Nfsstat4 {
			r := e.do(nfs4.NfsArgop4{Argop: nfs4.OP_FREE_STATEID, OpfreeStateid: &nfs4.FREESTATEID4args{Stateid: s}})
			return statusOf(r.Ops[0])
		}
		if st := free(sid); st != nfs4.NFS4ERR_LOCKS_HELD {
			t.Errorf("FREE_STATEID of an open stateid: %v", st)
		}
		if st := free(stale); st != nfs4.NFS4ERR_STALE_STATEID {
			t.Errorf("FREE_STATEID of an unknown stateid: %v", st)
		}
		if st := free(anonymous); st != nfs4.NFS4ERR_BAD_STATEID {
			t.Errorf("FREE_STATEID of the anonymous stateid: %v", st)
		}
		// TEST_STATEID is not a 4.0 operation
		e0 := newEnv(t, 0, testFS(), nil)
		if r := e0.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_TEST_STATEID, OptestStateid: &nfs4.TESTSTATEID4args{}}); r.Status != nfs4.NFS4ERR_OP_ILLEGAL {
			t.Errorf("TEST_STATEID in 4.0: %v", r.Status)
		}
	})
}
