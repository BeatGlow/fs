package nfstest

import (
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

func setClientIDOp(verf [8]byte, id string) *nfs4.NfsArgop4 {
	return &nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID, Opsetclientid: &nfs4.SETCLIENTID4args{
		Client: nfs4.NfsClientId4{Verifier: verf, Id: []byte(id)},
	}}
}

func confirmOp(id nfs4.Clientid4, verf nfs4.Verifier4) *nfs4.NfsArgop4 {
	return &nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID_CONFIRM, OpsetclientidConfirm: &nfs4.SETCLIENTIDCONFIRM4args{Clientid: id, SetclientidConfirm: verf}}
}

func renewOp(id uint64) *nfs4.NfsArgop4 {
	return &nfs4.NfsArgop4{Argop: nfs4.OP_RENEW, Oprenew: &nfs4.RENEW4args{Clientid: nfs4.Clientid4(id)}}
}

func TestSetClientID(t *testing.T) {
	t.Parallel()
	e := newBare(t, testFS(), nil)
	v1, v2 := [8]byte{1}, [8]byte{2}
	set := func(verf [8]byte, id string) *nfs4.SETCLIENTID4resok {
		t.Helper()
		r := e.call(0, setClientIDOp(verf, id))
		e.mustOK(r)
		return r.Resarray[0].Opsetclientid.Resok4
	}
	confirm := func(ok *nfs4.SETCLIENTID4resok) nfs4.Nfsstat4 {
		return e.call(0, confirmOp(ok.Clientid, ok.SetclientidConfirm)).Status
	}

	a := set(v1, "alpha")
	if st := e.call(0, renewOp(uint64(a.Clientid))).Status; st != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Errorf("RENEW of an unconfirmed client: %v, want STALE_CLIENTID", st)
	}
	if st := e.call(0, confirmOp(a.Clientid, nfs4.Verifier4{7})).Status; st != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Errorf("confirm with the wrong verifier: %v", st)
	}
	if st := e.call(0, confirmOp(nfs4.Clientid4(12345), a.SetclientidConfirm)).Status; st != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Errorf("confirm of an unknown client ID: %v", st)
	}
	if st := confirm(a); st != nfs4.NFS4_OK {
		t.Fatalf("confirm: %v", st)
	}
	if st := confirm(a); st != nfs4.NFS4_OK {
		t.Errorf("repeated confirm: %v", st)
	}
	if st := e.call(0, renewOp(uint64(a.Clientid))).Status; st != nfs4.NFS4_OK {
		t.Errorf("RENEW: %v", st)
	}

	// the same client again: same client ID, new confirm verifier
	again := set(v1, "alpha")
	if again.Clientid != a.Clientid || again.SetclientidConfirm == a.SetclientidConfirm {
		t.Errorf("update gave client %d verifier %x, first was %d %x", again.Clientid, again.SetclientidConfirm, a.Clientid, a.SetclientidConfirm)
	}
	if st := confirm(again); st != nfs4.NFS4_OK {
		t.Errorf("confirm of update: %v", st)
	}
	if st := confirm(a); st != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Errorf("old confirm verifier after update: %v", st)
	}

	// a restarted client (new verifier) gets a new client ID; the old one
	// lives until the new one is confirmed
	b := set(v2, "alpha")
	if b.Clientid == a.Clientid {
		t.Error("restarted client kept its client ID")
	}
	if st := e.call(0, renewOp(uint64(a.Clientid))).Status; st != nfs4.NFS4_OK {
		t.Errorf("old client before the new one is confirmed: %v", st)
	}
	if st := confirm(b); st != nfs4.NFS4_OK {
		t.Fatalf("confirm: %v", st)
	}
	if st := e.call(0, renewOp(uint64(a.Clientid))).Status; st != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Errorf("old client after the new one is confirmed: %v", st)
	}

	// a second SETCLIENTID before confirming replaces the first
	c := set(v1, "beta")
	c2 := set(v2, "beta")
	if st := confirm(c); st != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Errorf("replaced unconfirmed record: %v", st)
	}
	if st := confirm(c2); st != nfs4.NFS4_OK {
		t.Errorf("replacement: %v", st)
	}
	// different ids are independent
	if st := e.call(0, renewOp(uint64(b.Clientid))).Status; st != nfs4.NFS4_OK {
		t.Errorf("other client disturbed: %v", st)
	}

	r := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4args{
		Owner: nfs4.LockOwner4{Clientid: b.Clientid, Owner: []byte("lo")},
	}})
	if r.Status != nfs4.NFS4_OK {
		t.Errorf("RELEASE_LOCKOWNER: %v", r.Status)
	}
	r = e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4args{
		Owner: nfs4.LockOwner4{Clientid: 1, Owner: []byte("lo")},
	}})
	if r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Errorf("RELEASE_LOCKOWNER with an unknown client: %v", r.Status)
	}
}

func TestObsoleteOpsInNewerMinors(t *testing.T) {
	t.Parallel()
	for _, minor := range []uint32{1, 2} {
		e := newEnv(t, minor, testFS(), nil)
		fh := e.fh("hello.txt")
		sid := nfs4.Stateid4{}
		for _, op := range []*nfs4.NfsArgop4{
			setClientIDOp([8]byte{}, "x"),
			confirmOp(1, nfs4.Verifier4{}),
			renewOp(1),
			{Argop: nfs4.OP_OPEN_CONFIRM, OpopenConfirm: &nfs4.OPENCONFIRM4args{OpenStateid: sid}},
			{Argop: nfs4.OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4args{}},
		} {
			e.nextSeq++
			r := e.call(minor, e.sequence(0, e.nextSeq, false), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: fh}}, op)
			if got := statusOf(r.Resarray[2]); got != nfs4.NFS4ERR_NOTSUPP {
				t.Errorf("4.%d %v: %v, want NOTSUPP", minor, op.Argop, got)
			}
		}
	}
}

// open40 sends OPEN for name in dir with the current seqid of owner.
func (e *env) open40(dir []byte, name, owner string, access, deny uint32) *nfs4.COMPOUND4res {
	e.t.Helper()
	op := e.openArgs(owner, access, deny, nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4(name)})
	return e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, &op)
}

func TestOpenConfirmClose40(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 0, testFS(), nil)
	dir := e.fh()
	rd := uint32(nfs4.OPEN4_SHARE_ACCESS_READ)

	r := e.open40(dir, "hello.txt", "own", rd, 0)
	e.mustOK(r)
	ok := r.Resarray[1].Opopen.Resok4
	if ok.Rflags&nfs4.OPEN4_RESULT_CONFIRM == 0 || ok.Rflags&nfs4.OPEN4_RESULT_LOCKTYPE_POSIX == 0 {
		t.Fatalf("rflags %#x: a new owner needs confirmation", ok.Rflags)
	}
	if ok.Stateid.Seqid != 1 || ok.Delegation.DelegationType != nfs4.OPEN_DELEGATE_NONE {
		t.Errorf("stateid %+v delegation %v", ok.Stateid, ok.Delegation.DelegationType)
	}
	// the opened file is the current filehandle
	g := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, func() *nfs4.NfsArgop4 {
		e.ownerSeq["own2"] = 0
		op := e.openArgs("own2", rd, 0, nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("hello.txt")})
		return &op
	}(), &nfs4.NfsArgop4{Argop: nfs4.OP_GETFH})
	e.mustOK(g)
	if !sameBytes(g.Resarray[2].Opgetfh.Resok4.Object, e.fh("hello.txt")) {
		t.Error("OPEN did not set the current filehandle to the file")
	}

	fh := e.fh("hello.txt")
	read := func(sid nfs4.Stateid4) nfs4.Nfsstat4 {
		return statusOf(e.do(opPutFH(fh), opRead(sid, 0, 5)).Ops[1])
	}
	if st := read(ok.Stateid); st != nfs4.NFS4ERR_BAD_STATEID {
		t.Errorf("READ before OPEN_CONFIRM: %v", st)
	}
	closeOp := func(seq uint32, sid nfs4.Stateid4) *nfs4.NfsArgop4 {
		return &nfs4.NfsArgop4{Argop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4args{Seqid: nfs4.Seqid4(seq), OpenStateid: sid}}
	}
	putfh := &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: fh}}
	confirm := func(sid nfs4.Stateid4, seq uint32) *nfs4.COMPOUND4res {
		return e.call(0, putfh, &nfs4.NfsArgop4{Argop: nfs4.OP_OPEN_CONFIRM, OpopenConfirm: &nfs4.OPENCONFIRM4args{OpenStateid: sid, Seqid: nfs4.Seqid4(seq)}})
	}
	if st := e.call(0, putfh, closeOp(e.ownerSeq["own"]+1, ok.Stateid)).Status; st != nfs4.NFS4ERR_BAD_STATEID {
		t.Errorf("CLOSE before OPEN_CONFIRM: %v", st)
	}
	// wrong seqid on the confirm
	if st := confirm(ok.Stateid, e.ownerSeq["own"]+5).Status; st != nfs4.NFS4ERR_BAD_SEQID {
		t.Errorf("OPEN_CONFIRM with a bad seqid: %v", st)
	}
	// wrong stateid
	if st := confirm(nfs4.Stateid4{Seqid: 1}, e.ownerSeq["own"]+1).Status; st != nfs4.NFS4ERR_STALE_STATEID {
		t.Errorf("OPEN_CONFIRM with a foreign stateid: %v", st)
	}
	e.ownerSeq["own"]++
	c := confirm(ok.Stateid, e.ownerSeq["own"])
	e.mustOK(c)
	sid := c.Resarray[1].OpopenConfirm.Resok4.Stateid
	if sid.Other != ok.Stateid.Other || sid.Seqid != 2 {
		t.Errorf("confirmed stateid %+v", sid)
	}
	// replay of the confirm gets the cached answer
	if rep := confirm(ok.Stateid, e.ownerSeq["own"]); rep.Status != nfs4.NFS4_OK || rep.Resarray[1].OpopenConfirm.Resok4.Stateid != sid {
		t.Errorf("replayed OPEN_CONFIRM: %v %+v", rep.Status, rep.Resarray)
	}
	// confirming twice is an error
	if st := confirm(sid, e.ownerSeq["own"]+1).Status; st != nfs4.NFS4ERR_BAD_STATEID {
		t.Errorf("second OPEN_CONFIRM: %v", st)
	}
	if st := read(sid); st != nfs4.NFS4_OK {
		t.Errorf("READ after OPEN_CONFIRM: %v", st)
	}
	if st := e.srv.Stats().OpenStates; st != 2 {
		t.Errorf("open states = %d, want 2", st)
	}

	// a second OPEN of the same file by the same, now confirmed, owner
	op := e.openArgs("own", rd, 0, nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("hello.txt")})
	r2 := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, &op)
	e.mustOK(r2)
	ok2 := r2.Resarray[1].Opopen.Resok4
	if ok2.Rflags&nfs4.OPEN4_RESULT_CONFIRM != 0 || ok2.Stateid.Other != sid.Other || ok2.Stateid.Seqid != sid.Seqid+1 {
		t.Errorf("second open: flags %#x stateid %+v (first %+v)", ok2.Rflags, ok2.Stateid, sid)
	}
	// seqid replay of OPEN returns the cached reply, not a new state
	replay := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, &op)
	if replay.Status != nfs4.NFS4_OK || replay.Resarray[1].Opopen.Resok4.Stateid != ok2.Stateid {
		t.Errorf("replayed OPEN: %v", replay.Status)
	}
	// an old stateid seqid is now old
	if st := read(sid); st != nfs4.NFS4ERR_OLD_STATEID {
		t.Errorf("READ with the pre-reopen stateid: %v", st)
	}

	// CLOSE: wrong seqid, then right
	if st := e.call(0, putfh, closeOp(e.ownerSeq["own"]+9, ok2.Stateid)).Status; st != nfs4.NFS4ERR_BAD_SEQID {
		t.Errorf("CLOSE with a bad seqid: %v", st)
	}
	e.ownerSeq["own"]++
	cl := e.call(0, putfh, closeOp(e.ownerSeq["own"], ok2.Stateid))
	e.mustOK(cl)
	if got := cl.Resarray[1].Opclose.OpenStateid; got.Other != sid.Other || got.Seqid != ok2.Stateid.Seqid+1 {
		t.Errorf("CLOSE stateid %+v", got)
	}
	if st := read(ok2.Stateid); st != nfs4.NFS4ERR_BAD_STATEID {
		t.Errorf("READ after CLOSE: %v", st)
	}
	// a retry of the same CLOSE gets the original reply even though the state is gone
	if rep := e.call(0, putfh, closeOp(e.ownerSeq["own"], ok2.Stateid)); rep.Status != nfs4.NFS4_OK || rep.Resarray[1].Opclose.OpenStateid.Other != sid.Other {
		t.Errorf("replayed CLOSE: %v", rep.Status)
	}
	if st := e.call(0, putfh, closeOp(e.ownerSeq["own"]+1, ok2.Stateid)).Status; st != nfs4.NFS4ERR_BAD_STATEID {
		t.Errorf("second CLOSE: %v", st)
	}
	if got := e.srv.Stats().OpenStates; got != 1 { // own2's unconfirmed open remains
		t.Errorf("open states = %d, want 1", got)
	}
}

func TestOpenErrors40(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 0, testFS(), nil)
	dir := e.fh()
	rd := uint32(nfs4.OPEN4_SHARE_ACCESS_READ)
	tests := []struct {
		name   string
		file   string
		access uint32
		deny   uint32
		create bool
		want   nfs4.Nfsstat4
	}{
		{"missing", "nope", rd, 0, false, nfs4.NFS4ERR_NOENT},
		{"directory", "dir", rd, 0, false, nfs4.NFS4ERR_ISDIR},
		{"symlink", "link", rd, 0, false, nfs4.NFS4ERR_SYMLINK},
		{"no access bits", "hello.txt", 0, 0, false, nfs4.NFS4ERR_INVAL},
		{"unknown access bits", "hello.txt", rd | 0x100, 0, false, nfs4.NFS4ERR_INVAL},
		{"bad deny", "hello.txt", rd, 9, false, nfs4.NFS4ERR_INVAL},
		{"write access", "hello.txt", nfs4.OPEN4_SHARE_ACCESS_WRITE, 0, false, nfs4.NFS4ERR_ROFS},
		{"read write access", "hello.txt", nfs4.OPEN4_SHARE_ACCESS_BOTH, 0, false, nfs4.NFS4ERR_ROFS},
		{"create", "new", rd, 0, true, nfs4.NFS4ERR_ROFS},
		{"create existing", "hello.txt", rd, 0, true, nfs4.NFS4ERR_ROFS},
		{"no read permission", "secret", rd, 0, false, nfs4.NFS4ERR_ACCESS},
		{"bad name", "a/b", rd, 0, false, nfs4.NFS4ERR_BADNAME},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op := e.openArgs("errs-"+tt.name, tt.access, tt.deny, nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4(tt.file)})
			if tt.create {
				op.Opopen.Openhow = nfs4.Openflag4{Opentype: nfs4.OPEN4_CREATE, How: &nfs4.Createhow4{Mode: nfs4.UNCHECKED4, Createattrs: &nfs4.Fattr4{}}}
			}
			r := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, &op)
			if got := statusOf(r.Resarray[len(r.Resarray)-1]); got != tt.want {
				t.Errorf("status = %v, want %v", got, tt.want)
			}
		})
	}
	t.Run("claims", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			claim nfs4.OpenClaim4
			want  nfs4.Nfsstat4
		}{
			{"previous", nfs4.OpenClaim4{Claim: nfs4.CLAIM_PREVIOUS, DelegateType: nfs4.OPEN_DELEGATE_NONE}, nfs4.NFS4ERR_NO_GRACE},
			{"fh in 4.0", nfs4.OpenClaim4{Claim: nfs4.CLAIM_FH}, nfs4.NFS4ERR_INVAL},
			{"delegate cur", nfs4.OpenClaim4{Claim: nfs4.CLAIM_DELEGATE_CUR, DelegateCurInfo: &nfs4.OpenClaimDelegateCur4{}}, nfs4.NFS4ERR_NOTSUPP},
			{"delegate prev", nfs4.OpenClaim4{Claim: nfs4.CLAIM_DELEGATE_PREV, FileDelegatePrev: nfs4.Component4("x")}, nfs4.NFS4ERR_NOTSUPP},
		} {
			op := e.openArgs("claims", rd, 0, c.claim)
			r := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, &op)
			if len(r.Resarray) < 2 {
				t.Fatalf("claim %v: %v", c.name, r.Status)
			}
			if got := statusOf(r.Resarray[1]); got != c.want {
				t.Errorf("claim %v: %v, want %v", c.name, got, c.want)
			}
		}
	})
	t.Run("no filehandle", func(t *testing.T) {
		op := e.openArgs("nofh", rd, 0, nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("x")})
		if r := e.call(0, &op); r.Status != nfs4.NFS4ERR_NOFILEHANDLE {
			t.Errorf("status = %v", r.Status)
		}
	})
	t.Run("unknown client", func(t *testing.T) {
		op := e.openArgs("ghost", rd, 0, nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("hello.txt")})
		op.Opopen.Owner.Clientid = 42
		r := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, &op)
		if got := statusOf(r.Resarray[1]); got != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("status = %v", got)
		}
	})
	t.Run("seqid", func(t *testing.T) {
		good := e.openArgs("seq", rd, 0, nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("hello.txt")})
		if r := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, &good); r.Status != nfs4.NFS4_OK {
			t.Fatal(r.Status)
		}
		skip := e.openArgs("seq", rd, 0, nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("hello.txt")})
		skip.Opopen.Seqid += 3
		r := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: dir}}, &skip)
		if got := statusOf(r.Resarray[1]); got != nfs4.NFS4ERR_BAD_SEQID {
			t.Errorf("skipped seqid: %v", got)
		}
	})
}

func TestOpenFailureAdvancesSeqid40(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 0, testFS(), nil)
	dir := e.fh()
	rd := uint32(nfs4.OPEN4_SHARE_ACCESS_READ)
	if r := e.open40(dir, "nope", "adv", rd, 0); statusOf(r.Resarray[1]) != nfs4.NFS4ERR_NOENT {
		t.Fatalf("setup: %v", r.Resarray)
	}
	// the failed OPEN used seqid 1, so seqid 2 is next
	if r := e.open40(dir, "hello.txt", "adv", rd, 0); r.Status != nfs4.NFS4_OK {
		t.Errorf("OPEN after a failed one: %v", r.Resarray)
	}
}

func TestShareReservations(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		fh := e.fh("hello.txt")
		open := func(owner string, deny uint32) nfs4.Nfsstat4 {
			t.Helper()
			claim := nfs4.OpenClaim4{Claim: nfs4.CLAIM_FH}
			ops := []nfs4.NfsArgop4{opPutFH(fh)}
			if minor == 0 {
				claim = nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("hello.txt")}
				ops = []nfs4.NfsArgop4{opPutFH(e.parentFH(fh))}
			}
			ops = append(ops, e.openArgs(owner, nfs4.OPEN4_SHARE_ACCESS_READ, deny, claim))
			r := e.do(ops...)
			return statusOf(r.Ops[len(r.Ops)-1])
		}
		if st := open("a", nfs4.OPEN4_SHARE_DENY_NONE); st != nfs4.NFS4_OK {
			t.Fatalf("first open: %v", st)
		}
		if st := open("b", nfs4.OPEN4_SHARE_DENY_NONE); st != nfs4.NFS4_OK {
			t.Errorf("second open with no deny: %v", st)
		}
		// c wants to keep readers out, but a and b are reading
		if st := open("c", nfs4.OPEN4_SHARE_DENY_READ); st != nfs4.NFS4ERR_SHARE_DENIED {
			t.Errorf("deny read against readers: %v, want SHARE_DENIED", st)
		}
		// deny write does not conflict with read access
		if st := open("d", nfs4.OPEN4_SHARE_DENY_WRITE); st != nfs4.NFS4_OK {
			t.Errorf("deny write against readers: %v", st)
		}
		// the same owner may widen its own open
		if st := open("a", nfs4.OPEN4_SHARE_DENY_NONE); st != nfs4.NFS4_OK {
			t.Errorf("reopen by the same owner: %v", st)
		}
	})
}

func TestClosedStatesRemoved(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		fh := e.fh("hello.txt")
		sid := e.openRead(fh, "o")
		if got := e.srv.Stats().OpenStates; got != 1 {
			t.Fatalf("open states = %d", got)
		}
		closeOp := nfs4.NfsArgop4{Argop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4args{Seqid: nfs4.Seqid4(e.ownerSeq["o"] + 1), OpenStateid: sid}}
		r := e.do(opPutFH(fh), closeOp)
		if r.Status != nfs4.NFS4_OK {
			t.Fatalf("CLOSE: %v", r.statuses())
		}
		got := r.Ops[1].Opclose.OpenStateid
		if minor >= 1 && got.Seqid != 0xffffffff {
			t.Errorf("CLOSE stateid seqid = %#x, want all ones", got.Seqid)
		}
		if n := e.srv.Stats().OpenStates; n != 0 {
			t.Errorf("open states = %d after CLOSE", n)
		}
		// special stateids cannot be closed
		if r := e.do(opPutFH(fh), nfs4.NfsArgop4{Argop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4args{}}); statusOf(r.Ops[1]) != nfs4.NFS4ERR_BAD_STATEID {
			t.Errorf("CLOSE of the anonymous stateid: %v", r.statuses())
		}
		if r := e.do(nfs4.NfsArgop4{Argop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4args{}}); r.Status != nfs4.NFS4ERR_NOFILEHANDLE {
			t.Errorf("CLOSE without filehandle: %v", r.statuses())
		}
	})
}

func TestOpCountsAndStats(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 0, testFS(), nil)
	e.do(opPutRoot(), opGetFH(), opGetFH())
	st := e.srv.Stats()
	if st.Ops[nfs4.OP_GETFH] != 2 || st.Ops[nfs4.OP_PUTROOTFH] != 1 || st.Ops[nfs4.OP_SETCLIENTID] != 1 {
		t.Errorf("ops = %v", st.Ops)
	}
	if st.Compounds != 3 || st.Connections != 1 || st.OpenConns != 1 || st.Clients != 1 || st.Sessions != 0 {
		t.Errorf("stats = %+v", st)
	}
}
