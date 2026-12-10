package nfstest

import (
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

const (
	// shareAccessMask holds the share_access bits that choose read or write.
	// The bits in wantMask are NFSv4.1 delegation hints this server ignores.
	shareAccessMask = 0x3
	wantMask        = 0xff00
)

// renew extends the lease of cl.
func (s *Server) renew(cl *client, now time.Time) { cl.lastRenew = now }

// ownerKey scopes an open-owner to its client.
func ownerKey(o nfs4.OpenOwner4) string { return string(o.Owner) }

// seqidNoAdvance lists the statuses that leave an open-owner's seqid where
// it was (RFC 7530 section 9.1.7).
func seqidNoAdvance(st nfs4.Nfsstat4) bool {
	switch st {
	case nfs4.NFS4ERR_BAD_SEQID, nfs4.NFS4ERR_STALE_CLIENTID, nfs4.NFS4ERR_STALE_STATEID,
		nfs4.NFS4ERR_BAD_STATEID, nfs4.NFS4ERR_OLD_STATEID, nfs4.NFS4ERR_BADXDR, nfs4.NFS4ERR_RESOURCE,
		nfs4.NFS4ERR_NOFILEHANDLE, nfs4.NFS4ERR_MOVED, nfs4.NFS4ERR_EXPIRED:
		return true
	}
	return false
}

// withSeqid runs body under the NFSv4.0 seqid rules of owner key of cl.
// create allows a first request to introduce the owner. A request that
// repeats the last seqid gets the cached reply of that request.
func (c *cctx) withSeqid(cl *client, key string, seqid uint32, op nfs4.NfsOpnum4, create bool, other [nfs4.NFS4_OTHER_SIZE]byte, body func(oo *openOwner) (nfs4.NfsResop4, nfs4.Nfsstat4)) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	oo, known := cl.owners[key]
	switch {
	case !known && !create:
		return c.fail(op, nfs4.NFS4ERR_BAD_STATEID)
	case !known:
		oo = &openOwner{seqid: seqid}
		if cl.owners == nil {
			cl.owners = make(map[string]*openOwner)
		}
		cl.owners[key] = oo
	case seqid == oo.seqid && oo.last != nil:
		if oo.lastOp != op {
			return c.fail(op, nfs4.NFS4ERR_BAD_SEQID)
		}
		r := *oo.last
		return r, resopStatus(r)
	case seqid != oo.seqid+1:
		return c.fail(op, nfs4.NFS4ERR_BAD_SEQID)
	}
	r, st := body(oo)
	if seqidNoAdvance(st) {
		if !known {
			delete(cl.owners, key)
		}
		return r, st
	}
	oo.seqid = seqid
	oo.lastOp = op
	oo.lastOther = other
	oo.last = &r
	return r, st
}

// resopStatus reads the status back from the results this package builds
// for operations with seqids.
func resopStatus(r nfs4.NfsResop4) nfs4.Nfsstat4 {
	switch r.Resop {
	case nfs4.OP_OPEN:
		return r.Opopen.Status
	case nfs4.OP_OPEN_CONFIRM:
		return r.OpopenConfirm.Status
	case nfs4.OP_CLOSE:
		return r.Opclose.Status
	}
	return nfs4.NFS4_OK
}

// openClient finds the client an OPEN acts for.
func (c *cctx) openClient(owner nfs4.OpenOwner4) (*client, nfs4.Nfsstat4) {
	f := c.s.faults
	if c.minor >= minor41 {
		return c.client, nfs4.NFS4_OK
	}
	switch {
	case f.takeStaleClientID():
		return nil, nfs4.NFS4ERR_STALE_CLIENTID
	case f.takeExpired():
		return nil, nfs4.NFS4ERR_EXPIRED
	}
	cl, st := c.s.clientByID(uint64(owner.Clientid))
	if st != nfs4.NFS4_OK {
		return nil, st
	}
	if !cl.confirmed {
		return nil, nfs4.NFS4ERR_STALE_CLIENTID
	}
	return cl, nfs4.NFS4_OK
}

func (c *cctx) opOpen(a *nfs4.OPEN4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_OPEN, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	if c.s.faults.inGrace(c.s.opts.Clock()) {
		return c.fail(nfs4.OP_OPEN, nfs4.NFS4ERR_GRACE)
	}
	cl, st := c.openClient(a.Owner)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_OPEN, st)
	}
	c.s.renew(cl, c.s.opts.Clock())
	if c.minor >= minor41 {
		return c.openBody(a, cl, nil)
	}
	return c.withSeqid(cl, ownerKey(a.Owner), uint32(a.Seqid), nfs4.OP_OPEN, true, [nfs4.NFS4_OTHER_SIZE]byte{}, func(oo *openOwner) (nfs4.NfsResop4, nfs4.Nfsstat4) {
		return c.openBody(a, cl, oo)
	})
}

// openTarget resolves the file an OPEN names.
func (c *cctx) openTarget(a *nfs4.OPEN4args) (*node, nfs4.Nfsstat4) {
	target := c.cur
	switch a.Claim.Claim {
	case nfs4.CLAIM_NULL:
		n, st := c.s.ns.child(c.cur, string(a.Claim.File))
		if st != nfs4.NFS4_OK {
			return nil, st
		}
		target = n
	case nfs4.CLAIM_FH:
		if c.minor < minor41 {
			return nil, nfs4.NFS4ERR_INVAL
		}
	case nfs4.CLAIM_PREVIOUS:
		return nil, nfs4.NFS4ERR_NO_GRACE
	case nfs4.CLAIM_DELEGATE_CUR, nfs4.CLAIM_DELEGATE_PREV, nfs4.CLAIM_DELEG_CUR_FH, nfs4.CLAIM_DELEG_PREV_FH:
		return nil, nfs4.NFS4ERR_NOTSUPP
	default:
		return nil, nfs4.NFS4ERR_INVAL
	}
	obj, st := c.s.ns.stat(target)
	if st != nfs4.NFS4_OK {
		return nil, st
	}
	if !obj.regular {
		if obj.isLink {
			return nil, nfs4.NFS4ERR_SYMLINK
		}
		return nil, c.wrongType(obj, nfs4.NFS4ERR_INVAL)
	}
	return target, nfs4.NFS4_OK
}

func (c *cctx) openBody(a *nfs4.OPEN4args, cl *client, oo *openOwner) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_OPEN, st) }
	access := a.ShareAccess & shareAccessMask
	badBits := a.ShareAccess &^ shareAccessMask
	if c.minor >= minor41 {
		badBits &^= wantMask
	}
	switch {
	case access == 0 || badBits != 0 || a.ShareDeny > nfs4.OPEN4_SHARE_DENY_BOTH:
		return fail(nfs4.NFS4ERR_INVAL)
	case a.Openhow.Opentype == nfs4.OPEN4_CREATE:
		return fail(nfs4.NFS4ERR_ROFS)
	case a.Openhow.Opentype != nfs4.OPEN4_NOCREATE:
		return fail(nfs4.NFS4ERR_INVAL)
	}
	target, st := c.openTarget(a)
	if st != nfs4.NFS4_OK {
		return fail(st)
	}
	obj, _ := c.s.ns.stat(target)
	switch {
	case access&nfs4.OPEN4_SHARE_ACCESS_WRITE != 0:
		return fail(nfs4.NFS4ERR_ROFS)
	case !readable(obj.mode):
		return fail(nfs4.NFS4ERR_ACCESS)
	}
	key := ownerKey(a.Owner)
	var existing *openState
	for _, o := range c.s.st.opens {
		if o.node != target {
			continue
		}
		if o.client == cl && o.ownerKey == key {
			existing = o
			continue
		}
		if access&o.deny != 0 || a.ShareDeny&o.access != 0 {
			return fail(nfs4.NFS4ERR_SHARE_DENIED)
		}
	}
	os := existing
	if os == nil {
		os = &openState{other: c.s.st.stateidOther(), client: cl, ownerKey: key, node: target}
		c.s.st.opens[os.other] = os
	}
	os.access |= access
	os.deny |= a.ShareDeny
	os.seqid++
	if c.minor >= minor41 {
		os.confirmed = true
	}
	rflags := uint32(nfs4.OPEN4_RESULT_LOCKTYPE_POSIX)
	if c.minor == 0 {
		os.confirmed = os.confirmed || oo.confirmed
		if !os.confirmed {
			rflags |= nfs4.OPEN4_RESULT_CONFIRM
		}
	}
	dir, _ := c.s.ns.stat(c.cur)
	chg := c.s.changeOf(dir)
	c.cur = target
	return nfs4.NfsResop4{Resop: nfs4.OP_OPEN, Opopen: &nfs4.OPEN4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.OPEN4resok{
			Stateid:    nfs4.Stateid4{Seqid: os.seqid, Other: os.other},
			Cinfo:      nfs4.ChangeInfo4{Atomic: true, Before: nfs4.Changeid4(chg), After: nfs4.Changeid4(chg)},
			Rflags:     rflags,
			Delegation: nfs4.OpenDelegation4{DelegationType: nfs4.OPEN_DELEGATE_NONE},
		},
	}}, nfs4.NFS4_OK
}

// stateOpen finds the open state a stateid of CLOSE or OPEN_CONFIRM names
// for the current filehandle.
func (c *cctx) stateOpen(sid nfs4.Stateid4) (*openState, nfs4.Nfsstat4) {
	if isAnonymous(sid) || isBypass(sid) {
		return nil, nfs4.NFS4ERR_BAD_STATEID
	}
	if c.s.faults.takeExpired() {
		return nil, nfs4.NFS4ERR_EXPIRED
	}
	o, st := c.s.lookupOpen(c.minor, sid)
	if st != nfs4.NFS4_OK {
		return nil, st
	}
	if o.node != c.cur {
		return nil, nfs4.NFS4ERR_BAD_STATEID
	}
	return o, nfs4.NFS4_OK
}

func (c *cctx) opOpenConfirm(a *nfs4.OPENCONFIRM4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_OPEN_CONFIRM, st) }
	if c.cur == nil {
		return fail(nfs4.NFS4ERR_NOFILEHANDLE)
	}
	obj, st := c.s.ns.stat(c.cur)
	if st != nfs4.NFS4_OK {
		return fail(st)
	}
	if !obj.regular {
		return fail(c.wrongType(obj, nfs4.NFS4ERR_INVAL))
	}
	known, ok := c.s.st.opens[a.OpenStateid.Other]
	if !ok {
		_, st := c.stateOpen(a.OpenStateid)
		return fail(st)
	}
	c.s.renew(known.client, c.s.opts.Clock())
	return c.withSeqid(known.client, known.ownerKey, uint32(a.Seqid), nfs4.OP_OPEN_CONFIRM, false, a.OpenStateid.Other, func(oo *openOwner) (nfs4.NfsResop4, nfs4.Nfsstat4) {
		os, st := c.stateOpen(a.OpenStateid)
		if st != nfs4.NFS4_OK {
			return fail(st)
		}
		if os.confirmed {
			return fail(nfs4.NFS4ERR_BAD_STATEID)
		}
		os.confirmed = true
		oo.confirmed = true
		os.seqid++
		return nfs4.NfsResop4{Resop: nfs4.OP_OPEN_CONFIRM, OpopenConfirm: &nfs4.OPENCONFIRM4res{
			Status: nfs4.NFS4_OK,
			Resok4: &nfs4.OPENCONFIRM4resok{Stateid: nfs4.Stateid4{Seqid: os.seqid, Other: os.other}},
		}}, nfs4.NFS4_OK
	})
}

// replayedClose finds the cached reply to a CLOSE that the server already
// executed, so a retry after a lost reply gets the original answer even
// though the open state is gone (RFC 7530 section 9.1.7).
func (c *cctx) replayedClose(a *nfs4.CLOSE4args) (nfs4.NfsResop4, bool) {
	for _, cl := range c.s.st.clients {
		for _, oo := range cl.owners {
			if oo.lastOp == nfs4.OP_CLOSE && oo.seqid == uint32(a.Seqid) && oo.lastOther == a.OpenStateid.Other && oo.last != nil {
				return *oo.last, true
			}
		}
	}
	return nfs4.NfsResop4{}, false
}

func (c *cctx) opClose(a *nfs4.CLOSE4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	fail := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_CLOSE, st) }
	if c.cur == nil {
		return fail(nfs4.NFS4ERR_NOFILEHANDLE)
	}
	closeIt := func(os *openState) (nfs4.NfsResop4, nfs4.Nfsstat4) {
		delete(c.s.st.opens, os.other)
		sid := nfs4.Stateid4{Seqid: os.seqid + 1, Other: os.other}
		if c.minor >= minor41 {
			sid.Seqid = 0xffffffff // the stateid is dead; RFC 8881 section 18.2.3
		}
		return nfs4.NfsResop4{Resop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4res{Status: nfs4.NFS4_OK, OpenStateid: &sid}}, nfs4.NFS4_OK
	}
	if c.minor >= minor41 {
		os, st := c.stateOpen(a.OpenStateid)
		if st != nfs4.NFS4_OK {
			return fail(st)
		}
		c.s.renew(os.client, c.s.opts.Clock())
		return closeIt(os)
	}
	known, ok := c.s.st.opens[a.OpenStateid.Other]
	if !ok {
		if r, replay := c.replayedClose(a); replay {
			return r, nfs4.NFS4_OK
		}
		_, st := c.stateOpen(a.OpenStateid)
		return fail(st)
	}
	c.s.renew(known.client, c.s.opts.Clock())
	return c.withSeqid(known.client, known.ownerKey, uint32(a.Seqid), nfs4.OP_CLOSE, false, a.OpenStateid.Other, func(*openOwner) (nfs4.NfsResop4, nfs4.Nfsstat4) {
		os, st := c.stateOpen(a.OpenStateid)
		if st != nfs4.NFS4_OK {
			return fail(st)
		}
		if !os.confirmed {
			return fail(nfs4.NFS4ERR_BAD_STATEID)
		}
		return closeIt(os)
	})
}
