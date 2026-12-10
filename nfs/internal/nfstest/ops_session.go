package nfstest

import (
	"encoding/binary"
	"slices"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// Limits the server puts on a session's fore channel.
const (
	maxRequestSize   = 1 << 20
	maxOperations    = 64
	maxCachedReply   = 4096
	minChannelSize   = 1024
	serverMajorID    = "nfstest"
	serverScope      = "nfstest-scope"
	flagsMask        = nfs4.EXCHGID4_FLAG_SUPP_MOVED_REFER | nfs4.EXCHGID4_FLAG_SUPP_MOVED_MIGR | nfs4.EXCHGID4_FLAG_BIND_PRINC_STATEID | nfs4.EXCHGID4_FLAG_MASK_PNFS | nfs4.EXCHGID4_FLAG_UPD_CONFIRMED_REC_A
	replyHeadroom    = 4096
	exchangeIDFlagsR = nfs4.EXCHGID4_FLAG_USE_NON_PNFS
)

func (c *cctx) opExchangeID(a *nfs4.EXCHANGEID4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_EXCHANGE_ID, st) }
	s := c.s
	if s.faults.takeStaleClientID() {
		return fail(nfs4.NFS4ERR_STALE_CLIENTID)
	}
	switch {
	case a.Flags&^flagsMask != 0:
		return fail(nfs4.NFS4ERR_INVAL)
	case a.StateProtect.How != nfs4.SP4_NONE:
		return fail(nfs4.NFS4ERR_INVAL) // only AUTH_SYS and AUTH_NONE: no machine credentials or SSV
	}
	now := s.opts.Clock()
	owner := string(a.Clientowner.Ownerid)
	conf, unconf := s.findOwner(owner, false)
	update := a.Flags&nfs4.EXCHGID4_FLAG_UPD_CONFIRMED_REC_A != 0
	var cl *client
	switch {
	case update && conf == nil:
		return fail(nfs4.NFS4ERR_NOENT)
	case update && conf.verifier != a.Clientowner.Verifier:
		return fail(nfs4.NFS4ERR_NOT_SAME)
	case conf != nil && conf.verifier == a.Clientowner.Verifier:
		cl = conf // the same client again: a retry, or an update of its record
	default:
		if unconf != nil {
			delete(s.st.clients, unconf.id)
		}
		cl = &client{
			id:        s.st.newClientID(),
			owner:     owner,
			verifier:  a.Clientowner.Verifier,
			created:   now,
			lastRenew: now,
			csSeq:     1,
		}
		s.st.clients[cl.id] = cl
	}
	flags := uint32(exchangeIDFlagsR)
	if cl.confirmed {
		flags |= nfs4.EXCHGID4_FLAG_CONFIRMED_R
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_EXCHANGE_ID, OpexchangeId: &nfs4.EXCHANGEID4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.EXCHANGEID4resok{
			Clientid:     nfs4.Clientid4(cl.id),
			Sequenceid:   nfs4.Sequenceid4(cl.csSeq),
			Flags:        flags,
			StateProtect: nfs4.StateProtect4R{How: nfs4.SP4_NONE},
			ServerOwner:  nfs4.ServerOwner4{MajorId: []byte(serverMajorID)},
			ServerScope:  []byte(serverScope),
			ServerImplId: []nfs4.NfsImplId4{{Domain: nfs4.Utf8strCis("example.test"), Name: nfs4.Utf8strCs("nfstest")}},
		},
	}}, nfs4.NFS4_OK
}

// negotiate picks the fore channel attributes of a new session from what the
// client asked for.
func (s *Server) negotiate(req nfs4.ChannelAttrs4) (nfs4.ChannelAttrs4, nfs4.Nfsstat4) {
	got := nfs4.ChannelAttrs4{
		Maxrequestsize:        min(req.Maxrequestsize, maxRequestSize),
		Maxresponsesize:       min(req.Maxresponsesize, nfs4.Count4(s.opts.MaxRead+replyHeadroom)),
		MaxresponsesizeCached: min(req.MaxresponsesizeCached, maxCachedReply),
		Maxoperations:         min(req.Maxoperations, maxOperations),
		Maxrequests:           min(req.Maxrequests, nfs4.Count4(s.opts.MaxSlots)), //nolint:gosec // MaxSlots is small
	}
	if got.Maxrequestsize < minChannelSize || got.Maxresponsesize < minChannelSize ||
		got.MaxresponsesizeCached < 128 || got.Maxoperations < 4 || got.Maxrequests < 1 {
		return got, nfs4.NFS4ERR_TOOSMALL
	}
	return got, nfs4.NFS4_OK
}

func (c *cctx) opCreateSession(a *nfs4.CREATESESSION4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_CREATE_SESSION, st) }
	s := c.s
	if s.faults.takeStaleClientID() {
		return fail(nfs4.NFS4ERR_STALE_CLIENTID)
	}
	cl, ok := s.st.clients[uint64(a.Clientid)]
	if !ok || cl.lapsed || cl.v40 {
		return fail(nfs4.NFS4ERR_STALE_CLIENTID)
	}
	seq := uint32(a.Sequence)
	if cl.csReply != nil && seq == cl.csSeq-1 {
		r := *cl.csReply // a retry of the last CREATE_SESSION gets the same answer
		return createSessionRes(&r), nfs4.NFS4_OK
	}
	if seq != cl.csSeq {
		return fail(nfs4.NFS4ERR_SEQ_MISORDERED)
	}
	fore, st := s.negotiate(a.ForeChanAttrs)
	if st != nfs4.NFS4_OK {
		return fail(st)
	}
	var sid nfs4.Sessionid4
	binary.BigEndian.PutUint64(sid[:8], cl.id)
	binary.BigEndian.PutUint32(sid[8:12], uint32(s.st.next())) //nolint:gosec // counter stays small
	binary.BigEndian.PutUint32(sid[12:], s.st.boot)
	sess := &session{id: sid, client: cl, fore: fore, slots: make([]slot, fore.Maxrequests)}
	if cl.sessions == nil {
		cl.sessions = make(map[nfs4.Sessionid4]*session)
	}
	cl.sessions[sid] = sess
	s.st.sessions[sid] = sess
	if !cl.confirmed {
		if old, _ := s.findOwner(cl.owner, false); old != nil {
			s.purge(old) // the previous incarnation's state goes away
		}
		cl.confirmed = true
	}
	s.renew(cl, s.opts.Clock())
	cl.csSeq++
	resok := &nfs4.CREATESESSION4resok{
		Sessionid:     sid,
		Sequence:      a.Sequence,
		Flags:         0,
		ForeChanAttrs: fore,
		// There is no backchannel; these are the smallest attributes a client will accept.
		BackChanAttrs: nfs4.ChannelAttrs4{Maxrequests: 1, Maxoperations: 2, Maxrequestsize: minChannelSize, Maxresponsesize: minChannelSize, MaxresponsesizeCached: 128},
	}
	cl.csReply = resok
	return createSessionRes(resok), nfs4.NFS4_OK
}

func createSessionRes(r *nfs4.CREATESESSION4resok) nfs4.NfsResop4 {
	return nfs4.NfsResop4{Resop: nfs4.OP_CREATE_SESSION, OpcreateSession: &nfs4.CREATESESSION4res{Status: nfs4.NFS4_OK, Resok4: r}}
}

func (c *cctx) opSequence(a *nfs4.SEQUENCE4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_SEQUENCE, st) }
	s := c.s
	sess, ok := s.st.sessions[a.Sessionid]
	if !ok || s.faults.takeBadSession() {
		return fail(nfs4.NFS4ERR_BADSESSION)
	}
	slots := sess.slots
	switch {
	case int(a.Slotid) >= len(slots):
		return fail(nfs4.NFS4ERR_BADSLOT)
	case a.HighestSlotid < a.Slotid || int(a.HighestSlotid) >= len(slots):
		return fail(nfs4.NFS4ERR_BAD_HIGH_SLOT)
	}
	sl := &slots[a.Slotid]
	seq := uint32(a.Sequenceid)
	if seq == sl.seqid && sl.used {
		switch {
		case sl.digest != c.digest:
			return fail(nfs4.NFS4ERR_SEQ_FALSE_RETRY)
		case sl.reply == nil:
			return fail(nfs4.NFS4ERR_RETRY_UNCACHED_REP)
		}
		c.replay = slices.Clone(sl.reply)
		return nfs4.NfsResop4{}, nfs4.NFS4_OK
	}
	if seq != sl.seqid+1 {
		return fail(nfs4.NFS4ERR_SEQ_MISORDERED)
	}
	switch {
	case uint32(c.reqSize) > uint32(sess.fore.Maxrequestsize): //nolint:gosec // record sizes are bounded
		return fail(nfs4.NFS4ERR_REQ_TOO_BIG)
	case uint32(c.nops) > uint32(sess.fore.Maxoperations): //nolint:gosec // op counts are bounded
		return fail(nfs4.NFS4ERR_TOO_MANY_OPS)
	}
	sl.seqid = seq
	sl.used = true
	sl.reply = nil
	c.sess, c.client, c.slot, c.cache = sess, sess.client, sl, a.Cachethis
	s.renew(sess.client, s.opts.Clock())
	top := nfs4.Slotid4(len(slots) - 1) //nolint:gosec // MaxSlots is small
	return nfs4.NfsResop4{Resop: nfs4.OP_SEQUENCE, Opsequence: &nfs4.SEQUENCE4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.SEQUENCE4resok{
			Sessionid:           a.Sessionid,
			Sequenceid:          a.Sequenceid,
			Slotid:              a.Slotid,
			HighestSlotid:       top,
			TargetHighestSlotid: top,
		},
	}}, nfs4.NFS4_OK
}

func (c *cctx) opDestroySession(a *nfs4.DESTROYSESSION4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	sess, ok := c.s.st.sessions[a.Sessionid]
	if !ok {
		return c.fail(nfs4.OP_DESTROY_SESSION, nfs4.NFS4ERR_BADSESSION)
	}
	delete(c.s.st.sessions, sess.id)
	delete(sess.client.sessions, sess.id)
	if sess == c.sess {
		c.noCache = true
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_DESTROY_SESSION, OpdestroySession: &nfs4.DESTROYSESSION4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opDestroyClientID(a *nfs4.DESTROYCLIENTID4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	s := c.s
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_DESTROY_CLIENTID, st) }
	if s.faults.takeStaleClientID() {
		return fail(nfs4.NFS4ERR_STALE_CLIENTID)
	}
	cl, ok := s.st.clients[uint64(a.Clientid)]
	if !ok || cl.lapsed || cl.v40 {
		return fail(nfs4.NFS4ERR_STALE_CLIENTID)
	}
	busy := len(cl.sessions) > 0
	for _, o := range s.st.opens {
		busy = busy || o.client == cl
	}
	if busy {
		return fail(nfs4.NFS4ERR_CLIENTID_BUSY)
	}
	delete(s.st.clients, cl.id)
	return nfs4.NfsResop4{Resop: nfs4.OP_DESTROY_CLIENTID, OpdestroyClientid: &nfs4.DESTROYCLIENTID4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opReclaimComplete(a *nfs4.RECLAIMCOMPLETE4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_RECLAIM_COMPLETE, st) }
	switch {
	case a.OneFs && c.cur == nil:
		return fail(nfs4.NFS4ERR_NOFILEHANDLE)
	case !a.OneFs && c.client.reclaimComplete:
		return fail(nfs4.NFS4ERR_COMPLETE_ALREADY)
	}
	if !a.OneFs {
		c.client.reclaimComplete = true
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_RECLAIM_COMPLETE, OpreclaimComplete: &nfs4.RECLAIMCOMPLETE4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opBindConn(a *nfs4.BINDCONNTOSESSION4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) {
		return c.fail(nfs4.OP_BIND_CONN_TO_SESSION, st)
	}
	if _, ok := c.s.st.sessions[a.Sessid]; !ok {
		return fail(nfs4.NFS4ERR_BADSESSION)
	}
	if a.UseConnInRdmaMode {
		return fail(nfs4.NFS4ERR_INVAL)
	}
	switch a.Dir {
	case nfs4.CDFC4_FORE, nfs4.CDFC4_FORE_OR_BOTH:
	default:
		return fail(nfs4.NFS4ERR_INVAL) // the session has no backchannel
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_BIND_CONN_TO_SESSION, OpbindConnToSession: &nfs4.BINDCONNTOSESSION4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.BINDCONNTOSESSION4resok{Sessid: a.Sessid, Dir: nfs4.CDFS4_FORE},
	}}, nfs4.NFS4_OK
}

func (c *cctx) opTestStateid(a *nfs4.TESTSTATEID4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	codes := make([]nfs4.Nfsstat4, len(a.Stateids))
	for i, sid := range a.Stateids {
		if isAnonymous(sid) || isBypass(sid) {
			codes[i] = nfs4.NFS4ERR_BAD_STATEID
			continue
		}
		_, codes[i] = c.s.lookupOpen(c.minor, sid)
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_TEST_STATEID, OptestStateid: &nfs4.TESTSTATEID4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.TESTSTATEID4resok{StatusCodes: codes},
	}}, nfs4.NFS4_OK
}

func (c *cctx) opFreeStateid(a *nfs4.FREESTATEID4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	st := nfs4.NFS4ERR_BAD_STATEID
	if !isAnonymous(a.Stateid) && !isBypass(a.Stateid) {
		_, st = c.s.lookupOpen(c.minor, a.Stateid)
		if st == nfs4.NFS4_OK {
			st = nfs4.NFS4ERR_LOCKS_HELD // an open stateid is freed by CLOSE
		}
	}
	return c.fail(nfs4.OP_FREE_STATEID, st)
}
