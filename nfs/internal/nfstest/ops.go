package nfstest

import (
	"io/fs"

	"github.com/beatglow/fs/nfs/internal/nfs4"
)

// dispatch runs one decoded operation. Operations that this server does not
// implement fall into two groups: write operations answer NFS4ERR_ROFS and
// everything else NFS4ERR_NOTSUPP.
func (c *cctx) dispatch(op *nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	switch op.Argop {
	case nfs4.OP_PUTROOTFH:
		return c.putRoot(op.Argop)
	case nfs4.OP_PUTPUBFH:
		return c.putRoot(op.Argop)
	case nfs4.OP_PUTFH:
		return c.opPutFH(op.Opputfh)
	case nfs4.OP_GETFH:
		return c.opGetFH()
	case nfs4.OP_SAVEFH:
		return c.opSaveFH()
	case nfs4.OP_RESTOREFH:
		return c.opRestoreFH()
	case nfs4.OP_LOOKUP:
		return c.opLookup(op.Oplookup)
	case nfs4.OP_LOOKUPP:
		return c.opLookupP()
	case nfs4.OP_GETATTR:
		return c.opGetAttr(op.Opgetattr)
	case nfs4.OP_ACCESS:
		return c.opAccess(op.Opaccess)
	case nfs4.OP_READ:
		return c.opRead(op.Opread)
	case nfs4.OP_READDIR:
		return c.opReadDir(op.Opreaddir)
	case nfs4.OP_READLINK:
		return c.opReadLink()
	case nfs4.OP_SECINFO:
		return c.opSecInfo(op.Opsecinfo)
	case nfs4.OP_OPEN:
		return c.opOpen(op.Opopen)
	case nfs4.OP_CLOSE:
		return c.opClose(op.Opclose)
	case nfs4.OP_SETCLIENTID, nfs4.OP_SETCLIENTID_CONFIRM, nfs4.OP_OPEN_CONFIRM, nfs4.OP_RENEW, nfs4.OP_RELEASE_LOCKOWNER:
		if c.minor >= minor41 {
			// Obsoleted by sessions (RFC 8881 section 18, "obsolete" operations).
			return c.fail(op.Argop, nfs4.NFS4ERR_NOTSUPP)
		}
		return c.dispatch40(op)
	case nfs4.OP_EXCHANGE_ID:
		return c.opExchangeID(op.OpexchangeId)
	case nfs4.OP_CREATE_SESSION:
		return c.opCreateSession(op.OpcreateSession)
	case nfs4.OP_SEQUENCE:
		return c.opSequence(op.Opsequence)
	case nfs4.OP_DESTROY_SESSION:
		return c.opDestroySession(op.OpdestroySession)
	case nfs4.OP_DESTROY_CLIENTID:
		return c.opDestroyClientID(op.OpdestroyClientid)
	case nfs4.OP_RECLAIM_COMPLETE:
		return c.opReclaimComplete(op.OpreclaimComplete)
	case nfs4.OP_BIND_CONN_TO_SESSION:
		return c.opBindConn(op.OpbindConnToSession)
	case nfs4.OP_SECINFO_NO_NAME:
		return c.opSecInfoNoName(op.OpsecinfoNoName)
	case nfs4.OP_TEST_STATEID:
		return c.opTestStateid(op.OptestStateid)
	case nfs4.OP_FREE_STATEID:
		return c.opFreeStateid(op.OpfreeStateid)
	case nfs4.OP_READ_PLUS:
		return c.opReadPlus(op.OpreadPlus)
	case nfs4.OP_SEEK:
		return c.opSeek(op.Opseek)
	case nfs4.OP_CREATE, nfs4.OP_LINK, nfs4.OP_REMOVE, nfs4.OP_RENAME, nfs4.OP_SETATTR, nfs4.OP_WRITE,
		nfs4.OP_COMMIT, nfs4.OP_ALLOCATE, nfs4.OP_DEALLOCATE, nfs4.OP_COPY, nfs4.OP_CLONE, nfs4.OP_WRITE_SAME:
		return c.readOnly(op.Argop)
	}
	return c.fail(op.Argop, nfs4.NFS4ERR_NOTSUPP)
}

func (c *cctx) dispatch40(op *nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	switch op.Argop {
	case nfs4.OP_SETCLIENTID:
		return c.opSetClientID(op.Opsetclientid)
	case nfs4.OP_SETCLIENTID_CONFIRM:
		return c.opSetClientIDConfirm(op.OpsetclientidConfirm)
	case nfs4.OP_OPEN_CONFIRM:
		return c.opOpenConfirm(op.OpopenConfirm)
	case nfs4.OP_RENEW:
		return c.opRenew(op.Oprenew)
	}
	return c.opReleaseLockOwner(op.OpreleaseLockowner)
}

// readOnly answers a write operation. A write needs a current filehandle
// first, so a missing one is reported before the read-only file system.
func (c *cctx) readOnly(op nfs4.NfsOpnum4) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(op, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	return c.fail(op, nfs4.NFS4ERR_ROFS)
}

func (c *cctx) putRoot(op nfs4.NfsOpnum4) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	c.cur = c.s.ns.pseudoRt
	if op == nfs4.OP_PUTPUBFH {
		return nfs4.NfsResop4{Resop: op, Opputpubfh: &nfs4.PUTPUBFH4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
	}
	return nfs4.NfsResop4{Resop: op, Opputrootfh: &nfs4.PUTROOTFH4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opPutFH(a *nfs4.PUTFH4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	n, st := c.s.ns.resolve(a.Object)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_PUTFH, st)
	}
	c.cur = n
	return nfs4.NfsResop4{Resop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opGetFH() (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_GETFH, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_GETFH, Opgetfh: &nfs4.GETFH4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.GETFH4resok{Object: c.s.ns.handle(c.cur)},
	}}, nfs4.NFS4_OK
}

func (c *cctx) opSaveFH() (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_SAVEFH, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	c.saved = c.cur
	return nfs4.NfsResop4{Resop: nfs4.OP_SAVEFH, Opsavefh: &nfs4.SAVEFH4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opRestoreFH() (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.saved == nil {
		return c.fail(nfs4.OP_RESTOREFH, nfs4.NFS4ERR_RESTOREFH)
	}
	c.cur = c.saved
	return nfs4.NfsResop4{Resop: nfs4.OP_RESTOREFH, Oprestorefh: &nfs4.RESTOREFH4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opLookup(a *nfs4.LOOKUP4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_LOOKUP, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	n, st := c.s.ns.child(c.cur, string(a.Objname))
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_LOOKUP, st)
	}
	c.cur = n
	return nfs4.NfsResop4{Resop: nfs4.OP_LOOKUP, Oplookup: &nfs4.LOOKUP4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

func (c *cctx) opLookupP() (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_LOOKUPP, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	n, st := c.s.ns.parentOf(c.cur)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_LOOKUPP, st)
	}
	c.cur = n
	return nfs4.NfsResop4{Resop: nfs4.OP_LOOKUPP, Oplookupp: &nfs4.LOOKUPP4res{Status: nfs4.NFS4_OK}}, nfs4.NFS4_OK
}

// fsidFor distinguishes the pseudo-fs from the export, as a server with a
// pseudo-fs would, so clients can detect the mount point crossing.
func fsidFor(n *node) nfs4.Fsid4 {
	if n.pseudo {
		return nfs4.Fsid4{Major: 0, Minor: 1}
	}
	return nfs4.Fsid4{Major: 1, Minor: 1}
}

// attrs encodes the attributes in request for n.
func (s *Server) attrs(minor uint32, n *node, request []uint32) (nfs4.Fattr4, nfs4.Nfsstat4) {
	obj, st := s.ns.stat(n)
	if st != nfs4.NFS4_OK {
		return nfs4.Fattr4{}, st
	}
	ac := &attrCtx{s: s, minor: minor, obj: obj, fh: s.ns.handle(n), mountedOn: n.id, fsid: fsidFor(n)}
	if n.isExportRoot() && n.parent != nil {
		ac.mountedOn = n.parent.id
	}
	return ac.encodeAttrs(request), nfs4.NFS4_OK
}

func (c *cctx) opGetAttr(a *nfs4.GETATTR4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_GETATTR, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	fa, st := c.s.attrs(c.minor, c.cur, a.Request)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_GETATTR, st)
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_GETATTR, Opgetattr: &nfs4.GETATTR4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.GETATTR4resok{Attributes: fa},
	}}, nfs4.NFS4_OK
}

// readable and executable report what the permission bits allow to anyone.
func readable(m fs.FileMode) bool   { return m&0o444 != 0 }
func executable(m fs.FileMode) bool { return m&0o111 != 0 }

func (c *cctx) opAccess(a *nfs4.ACCESS4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_ACCESS, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	obj, st := c.s.ns.stat(c.cur)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_ACCESS, st)
	}
	const known = nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_EXECUTE
	if a.Access&^(known|nfs4.ACCESS4_MODIFY|nfs4.ACCESS4_EXTEND|nfs4.ACCESS4_DELETE) != 0 {
		return c.fail(nfs4.OP_ACCESS, nfs4.NFS4ERR_INVAL)
	}
	var granted uint32
	if readable(obj.mode) {
		granted |= nfs4.ACCESS4_READ
	}
	if executable(obj.mode) {
		if obj.isDir {
			granted |= nfs4.ACCESS4_LOOKUP
		} else {
			granted |= nfs4.ACCESS4_EXECUTE
		}
	}
	supported := a.Access & known
	return nfs4.NfsResop4{Resop: nfs4.OP_ACCESS, Opaccess: &nfs4.ACCESS4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.ACCESS4resok{Supported: supported, Access: granted & supported},
	}}, nfs4.NFS4_OK
}

func (c *cctx) opReadLink() (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_READLINK, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	obj, st := c.s.ns.stat(c.cur)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_READLINK, st)
	}
	if !obj.isLink {
		return c.fail(nfs4.OP_READLINK, c.wrongType(obj, nfs4.NFS4ERR_INVAL))
	}
	target, st := c.s.ns.readLink(c.cur)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_READLINK, st)
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_READLINK, Opreadlink: &nfs4.READLINK4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.READLINK4resok{Link: nfs4.Linktext4(target)},
	}}, nfs4.NFS4_OK
}

// wrongType picks the status for an operation applied to an object of the
// wrong type: ISDIR for a directory, and for anything else the status 4.0
// uses (inv) or NFS4ERR_WRONG_TYPE from 4.1 on.
func (c *cctx) wrongType(obj object, inv nfs4.Nfsstat4) nfs4.Nfsstat4 {
	switch {
	case obj.isDir:
		return nfs4.NFS4ERR_ISDIR
	case c.minor >= minor41:
		return nfs4.NFS4ERR_WRONG_TYPE
	}
	return inv
}

var secFlavors = []nfs4.Secinfo4{{Flavor: nfs4.AUTH_SYS}, {Flavor: nfs4.AUTH_NONE}}

func (c *cctx) opSecInfo(a *nfs4.SECINFO4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_SECINFO, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	if _, st := c.s.ns.child(c.cur, string(a.Name)); st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_SECINFO, st)
	}
	if c.minor >= minor41 {
		c.cur = nil // consumed from 4.1 on (RFC 8881 section 18.29.3)
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4res{
		Status: nfs4.NFS4_OK,
		Resok4: nfs4.SECINFO4resok(secFlavors),
	}}, nfs4.NFS4_OK
}

func (c *cctx) opSecInfoNoName(style nfs4.SECINFONONAME4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if c.cur == nil {
		return c.fail(nfs4.OP_SECINFO_NO_NAME, nfs4.NFS4ERR_NOFILEHANDLE)
	}
	switch nfs4.SecinfoStyle4(style) {
	case nfs4.SECINFO_STYLE4_CURRENT_FH:
	case nfs4.SECINFO_STYLE4_PARENT:
		if _, st := c.s.ns.dirOf(c.cur); st != nfs4.NFS4_OK {
			return c.fail(nfs4.OP_SECINFO_NO_NAME, st)
		}
	default:
		return c.fail(nfs4.OP_SECINFO_NO_NAME, nfs4.NFS4ERR_INVAL)
	}
	c.cur = nil
	return nfs4.NfsResop4{Resop: nfs4.OP_SECINFO_NO_NAME, OpsecinfoNoName: &nfs4.SECINFONONAME4res{
		Status: nfs4.NFS4_OK,
		Resok4: nfs4.SECINFO4resok(secFlavors),
	}}, nfs4.NFS4_OK
}
