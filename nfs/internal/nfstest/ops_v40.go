package nfstest

import (
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

func (c *cctx) opSetClientID(a *nfs4.SETCLIENTID4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	s := c.s
	now := s.opts.Clock()
	owner := string(a.Client.Id)
	conf, unconf := s.findOwner(owner, true)
	if unconf != nil {
		delete(s.st.clients, unconf.id)
	}
	cl := &client{
		v40:         true,
		owner:       owner,
		verifier:    a.Client.Verifier,
		created:     now,
		lastRenew:   now,
		confirmVerf: s.st.newVerifier(),
	}
	if conf != nil && conf.verifier == a.Client.Verifier {
		// Same client instance, probably updating its callback: answer with
		// the confirmed client ID and a fresh confirm verifier (RFC 7530
		// section 16.33.5).
		conf.pendingConfirm = &cl.confirmVerf
		cl.id = conf.id
		return setClientIDRes(cl), nfs4.NFS4_OK
	}
	cl.id = s.st.newClientID()
	s.st.clients[cl.id] = cl
	return setClientIDRes(cl), nfs4.NFS4_OK
}

func setClientIDRes(cl *client) nfs4.NfsResop4 {
	return nfs4.NfsResop4{Resop: nfs4.OP_SETCLIENTID, Opsetclientid: &nfs4.SETCLIENTID4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.SETCLIENTID4resok{Clientid: nfs4.Clientid4(cl.id), SetclientidConfirm: cl.confirmVerf},
	}}
}

func (c *cctx) opSetClientIDConfirm(a *nfs4.SETCLIENTIDCONFIRM4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	s := c.s
	res := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) {
		if st != nfs4.NFS4_OK {
			return c.fail(nfs4.OP_SETCLIENTID_CONFIRM, st)
		}
		return nfs4.NfsResop4{Resop: nfs4.OP_SETCLIENTID_CONFIRM, OpsetclientidConfirm: &nfs4.SETCLIENTIDCONFIRM4res{Status: st}}, st
	}
	if s.faults.takeStaleClientID() {
		return res(nfs4.NFS4ERR_STALE_CLIENTID)
	}
	cl, ok := s.st.clients[uint64(a.Clientid)]
	if !ok || cl.lapsed || !cl.v40 {
		return res(nfs4.NFS4ERR_STALE_CLIENTID)
	}
	now := s.opts.Clock()
	if cl.confirmed {
		switch {
		case a.SetclientidConfirm == cl.confirmVerf:
		case cl.pendingConfirm != nil && a.SetclientidConfirm == *cl.pendingConfirm:
			cl.confirmVerf = *cl.pendingConfirm
			cl.pendingConfirm = nil
		default:
			return res(nfs4.NFS4ERR_STALE_CLIENTID)
		}
		s.renew(cl, now)
		return res(nfs4.NFS4_OK)
	}
	if a.SetclientidConfirm != cl.confirmVerf {
		return res(nfs4.NFS4ERR_STALE_CLIENTID)
	}
	if old, _ := s.findOwner(cl.owner, true); old != nil {
		s.purge(old) // a new incarnation replaces the old one and its state
	}
	cl.confirmed = true
	s.renew(cl, now)
	return res(nfs4.NFS4_OK)
}

func (c *cctx) opRenew(a *nfs4.RENEW4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	f := c.s.faults
	switch {
	case f.takeStaleClientID():
		return c.fail(nfs4.OP_RENEW, nfs4.NFS4ERR_STALE_CLIENTID)
	case f.takeExpired():
		return c.fail(nfs4.OP_RENEW, nfs4.NFS4ERR_EXPIRED)
	}
	cl, st := c.s.clientByID(uint64(a.Clientid))
	if st == nfs4.NFS4_OK && !cl.confirmed {
		st = nfs4.NFS4ERR_STALE_CLIENTID
	}
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_RENEW, st)
	}
	c.s.renew(cl, c.s.opts.Clock())
	return nfs4.NfsResop4{Resop: nfs4.OP_RENEW, Oprenew: &nfs4.RENEW4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opReleaseLockOwner(a *nfs4.RELEASELOCKOWNER4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	cl, st := c.s.clientByID(uint64(a.Owner.Clientid))
	if st == nfs4.NFS4_OK && !cl.confirmed {
		st = nfs4.NFS4ERR_STALE_CLIENTID
	}
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_RELEASE_LOCKOWNER, st)
	}
	c.s.renew(cl, c.s.opts.Clock())
	// The server never grants locks, so there is nothing to release.
	return nfs4.NfsResop4{Resop: nfs4.OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}
