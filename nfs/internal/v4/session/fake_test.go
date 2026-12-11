package session_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

// seqCall records one SEQUENCE the fake server received.
type seqCall struct {
	Session  nfs4.Sessionid4
	Slot     uint32
	Seq      uint32
	Highest  uint32
	Status   nfs4.Nfsstat4 // what the fake answered
	Executed bool
}

// fakeServer is a scripted NFSv4.1 server at the [session.Caller] level. It
// models slots and sequence IDs faithfully enough to notice a client that
// breaks the rules, and lets tests inject failures by SEQUENCE call number
// (counted from one across all sessions).
type fakeServer struct {
	t *testing.T

	mu       sync.Mutex
	grant    uint32 // slots granted by CREATE_SESSION
	target   uint32 // slots advertised as the target in SEQUENCE replies
	flags    uint32 // status flags in SEQUENCE replies
	maxOps   uint32
	maxReq   uint32
	maxResp  uint32
	clientID uint64
	nextSess byte
	sessions map[nfs4.Sessionid4]*fakeSession

	// Injection points. All are optional and run without the lock held.
	// failSeq returns a status other than OK to answer SEQUENCE with; the
	// request is not executed.
	failSeq func(n int, a *nfs4.SEQUENCE4args) nfs4.Nfsstat4

	// lose makes the call fail at the transport after the server executed it.
	lose func(n int) bool

	// exchange and create may replace the reply status of those operations.
	exchange func(n int) nfs4.Nfsstat4
	create   func(n int) nfs4.Nfsstat4

	// hold blocks a successful SEQUENCE after the slot is marked busy.
	hold func(n int)

	seqCalls       []seqCall
	exchangeArgs   []nfs4.EXCHANGEID4args
	createArgs     []nfs4.CREATESESSION4args
	reclaim        []bool
	order          []nfs4.NfsOpnum4 // non-SEQUENCE operations in order received
	exchangeCount  int
	createCount    int
	seqCount       int
	exchangeResOK  func(*nfs4.EXCHANGEID4resok)
	createResOK    func(*nfs4.CREATESESSION4resok)
	payloadResults int
	bind           func(n int) nfs4.Nfsstat4
	bindCount      int
	loseErr        error
}

type fakeSession struct {
	last  map[uint32]uint32
	busy  map[uint32]bool
	cache map[uint32]*nfs4.Result // replies the client asked to cache
}

func newFake(t *testing.T) *fakeServer {
	return &fakeServer{
		t: t, grant: 8, target: 8, maxOps: 64, maxReq: 1 << 20, maxResp: 1 << 20,
		sessions: map[nfs4.Sessionid4]*fakeSession{},
	}
}

func (f *fakeServer) config() session.Config {
	return session.Config{Caller: f, Minor: 1}
}

func okOp(op nfs4.NfsOpnum4) nfs4.NfsResop4 {
	r := nfs4.NfsResop4{Resop: op}
	switch op {
	case nfs4.OP_PUTROOTFH:
		r.Opputrootfh = &nfs4.PUTROOTFH4res{}
	case nfs4.OP_RECLAIM_COMPLETE:
		r.OpreclaimComplete = &nfs4.RECLAIMCOMPLETE4res{}
	case nfs4.OP_DESTROY_SESSION:
		r.OpdestroySession = &nfs4.DESTROYSESSION4res{}
	case nfs4.OP_DESTROY_CLIENTID:
		r.OpdestroyClientid = &nfs4.DESTROYCLIENTID4res{}
	default:
		r.Opputrootfh = &nfs4.PUTROOTFH4res{}
		r.Resop = nfs4.OP_PUTROOTFH
	}
	return r
}

var errLost = errors.New("connection lost")

// Call implements [session.Caller].
func (f *fakeServer) Call(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ops := c.Ops()
	if len(ops) == 0 {
		f.t.Errorf("empty compound")
		return nil, errors.New("empty")
	}
	if c.Minor == 0 {
		f.t.Errorf("compound sent with minor version 0")
	}
	if ops[0].Argop == nfs4.OP_SEQUENCE {
		return f.sequence(ctx, ops)
	}
	return f.session(ops)
}

// session answers the operations that travel without SEQUENCE.
func (f *fakeServer) session(ops []nfs4.NfsArgop4) (*nfs4.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(ops) != 1 {
		f.t.Errorf("%d operations without SEQUENCE", len(ops))
	}
	op := ops[0]
	res := &nfs4.Result{}
	switch op.Argop {
	case nfs4.OP_EXCHANGE_ID:
		f.exchangeCount++
		f.exchangeArgs = append(f.exchangeArgs, *op.OpexchangeId)
		st := nfs4.NFS4_OK
		if f.exchange != nil {
			f.mu.Unlock()
			st = f.exchange(f.exchangeCount)
			f.mu.Lock()
		}
		r := nfs4.NfsResop4{Resop: op.Argop, OpexchangeId: &nfs4.EXCHANGEID4res{Status: st}}
		if st == nfs4.NFS4_OK {
			f.clientID++
			ok := &nfs4.EXCHANGEID4resok{
				Clientid: nfs4.Clientid4(f.clientID), Sequenceid: 7,
				Flags:        nfs4.EXCHGID4_FLAG_USE_NON_PNFS | nfs4.EXCHGID4_FLAG_CONFIRMED_R,
				StateProtect: nfs4.StateProtect4R{How: nfs4.SP4_NONE},
			}
			if f.exchangeResOK != nil {
				f.exchangeResOK(ok)
			}
			r.OpexchangeId.Resok4 = ok
		}
		res.Status, res.Ops = st, []nfs4.NfsResop4{r}
	case nfs4.OP_CREATE_SESSION:
		f.createCount++
		a := *op.OpcreateSession
		f.createArgs = append(f.createArgs, a)
		st := nfs4.NFS4_OK
		if f.create != nil {
			f.mu.Unlock()
			st = f.create(f.createCount)
			f.mu.Lock()
		}
		r := nfs4.NfsResop4{Resop: op.Argop, OpcreateSession: &nfs4.CREATESESSION4res{Status: st}}
		if st == nfs4.NFS4_OK {
			f.nextSess++
			var id nfs4.Sessionid4
			id[0] = f.nextSess
			f.sessions[id] = &fakeSession{last: map[uint32]uint32{}, busy: map[uint32]bool{}, cache: map[uint32]*nfs4.Result{}}
			fore := a.ForeChanAttrs
			fore.Maxrequests = nfs4.Count4(min(uint32(fore.Maxrequests), f.grant))
			fore.Maxoperations = nfs4.Count4(f.maxOps)
			fore.Maxrequestsize = nfs4.Count4(min(uint32(fore.Maxrequestsize), f.maxReq))
			fore.Maxresponsesize = nfs4.Count4(min(uint32(fore.Maxresponsesize), f.maxResp))
			ok := &nfs4.CREATESESSION4resok{Sessionid: id, Sequence: a.Sequence, ForeChanAttrs: fore}
			if f.createResOK != nil {
				f.createResOK(ok)
			}
			r.OpcreateSession.Resok4 = ok
		}
		res.Status, res.Ops = st, []nfs4.NfsResop4{r}
	case nfs4.OP_BIND_CONN_TO_SESSION:
		f.bindCount++
		st := nfs4.NFS4_OK
		if f.bind != nil {
			f.mu.Unlock()
			st = f.bind(f.bindCount)
			f.mu.Lock()
		}
		if _, ok := f.sessions[op.OpbindConnToSession.Sessid]; !ok && st == nfs4.NFS4_OK {
			st = nfs4.NFS4ERR_BADSESSION
		}
		f.order = append(f.order, op.Argop)
		res.Status = st
		res.Ops = []nfs4.NfsResop4{{Resop: op.Argop, OpbindConnToSession: &nfs4.BINDCONNTOSESSION4res{Status: st}}}
	case nfs4.OP_DESTROY_SESSION:
		f.order = append(f.order, op.Argop)
		delete(f.sessions, op.OpdestroySession.Sessionid)
		res.Ops = []nfs4.NfsResop4{okOp(op.Argop)}
	case nfs4.OP_DESTROY_CLIENTID:
		f.order = append(f.order, op.Argop)
		res.Ops = []nfs4.NfsResop4{okOp(op.Argop)}
	default:
		f.t.Errorf("unexpected operation %v without SEQUENCE", op.Argop)
		return nil, errors.New("unexpected")
	}
	return res, nil
}

func seqReply(st nfs4.Nfsstat4, ok *nfs4.SEQUENCE4resok) nfs4.NfsResop4 {
	return nfs4.NfsResop4{Resop: nfs4.OP_SEQUENCE, Opsequence: &nfs4.SEQUENCE4res{Status: st, Resok4: ok}}
}

func (f *fakeServer) sequence(_ context.Context, ops []nfs4.NfsArgop4) (*nfs4.Result, error) {
	a := *ops[0].Opsequence
	f.mu.Lock()
	f.seqCount++
	n := f.seqCount
	call := seqCall{Session: a.Sessionid, Slot: uint32(a.Slotid), Seq: uint32(a.Sequenceid), Highest: uint32(a.HighestSlotid)}
	failSeq, lose, hold := f.failSeq, f.lose, f.hold
	f.mu.Unlock()

	st := nfs4.NFS4_OK
	if failSeq != nil {
		st = failSeq(n, &a)
	}

	f.mu.Lock()
	sess := f.sessions[a.Sessionid]
	switch {
	case st != nfs4.NFS4_OK:
	case sess == nil:
		st = nfs4.NFS4ERR_BADSESSION
	case uint32(a.Slotid) >= f.grant:
		st = nfs4.NFS4ERR_BADSLOT
	case sess.busy[uint32(a.Slotid)]:
		f.t.Errorf("slot %d used while a request was in flight", a.Slotid)
		st = nfs4.NFS4ERR_SEQ_MISORDERED
	case uint32(a.Sequenceid) == sess.last[uint32(a.Slotid)]+1:
		// New request.
	case uint32(a.Sequenceid) == sess.last[uint32(a.Slotid)]:
		if cached := sess.cache[uint32(a.Slotid)]; cached != nil {
			f.mu.Unlock()
			return cached, nil
		}
		st = nfs4.NFS4ERR_RETRY_UNCACHED_REP
	default:
		st = nfs4.NFS4ERR_SEQ_MISORDERED
	}
	if st != nfs4.NFS4_OK {
		call.Status = st
		f.seqCalls = append(f.seqCalls, call)
		f.mu.Unlock()
		return &nfs4.Result{Status: st, Ops: []nfs4.NfsResop4{seqReply(st, nil)}}, nil
	}
	call.Executed = true
	f.seqCalls = append(f.seqCalls, call)
	sess.busy[uint32(a.Slotid)] = true
	flags, target := f.flags, f.target
	f.mu.Unlock()

	if hold != nil {
		hold(n)
	}

	f.mu.Lock()
	sess.busy[uint32(a.Slotid)] = false
	sess.last[uint32(a.Slotid)] = uint32(a.Sequenceid)
	res := &nfs4.Result{Ops: []nfs4.NfsResop4{seqReply(nfs4.NFS4_OK, &nfs4.SEQUENCE4resok{
		Sessionid: a.Sessionid, Sequenceid: a.Sequenceid, Slotid: a.Slotid,
		HighestSlotid: nfs4.Slotid4(f.grant - 1), TargetHighestSlotid: nfs4.Slotid4(target - 1), StatusFlags: flags,
	})}}
	for _, op := range ops[1:] {
		switch op.Argop {
		case nfs4.OP_RECLAIM_COMPLETE:
			f.reclaim = append(f.reclaim, op.OpreclaimComplete.OneFs)
		default:
			f.payloadResults++
		}
		f.order = append(f.order, op.Argop)
		res.Ops = append(res.Ops, okOp(op.Argop))
	}
	if a.Cachethis {
		sess.cache[uint32(a.Slotid)] = res
	} else {
		delete(sess.cache, uint32(a.Slotid))
	}
	loseErr := f.loseErr
	f.mu.Unlock()
	if lose != nil && lose(n) {
		if loseErr != nil {
			return nil, loseErr
		}
		return nil, errLost
	}
	return res, nil
}

// calls returns a copy of the SEQUENCE calls received so far.
func (f *fakeServer) calls() []seqCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seqCall(nil), f.seqCalls...)
}
