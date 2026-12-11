package nfstest

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

const maxCompoundOps = 4096

// firstMinor4_1 is the lowest minor version that has sessions.
const (
	minor40 = 0
	minor41 = 1
	minor42 = 2
)

// request is a decoded COMPOUND call.
type request struct {
	tag   nfs4.Utf8strCs
	minor uint32
	ops   []nfs4.NfsArgop4

	// bad is the index of an operation that could not be decoded, or -1.
	// An unknown opcode makes it the last operation (badStatus is OP_ILLEGAL);
	// a known opcode with undecodable arguments gives BADXDR.
	bad       int
	badOp     nfs4.NfsOpnum4
	badStatus nfs4.Nfsstat4
}

// decodeRequest parses COMPOUND4args by hand so that an unknown opcode or
// bad arguments in one operation become a per-operation error, as the RFC
// asks, instead of failing the whole call. It reports garbage when the
// header or the framing is broken.
func decodeRequest(args []byte) (req request, garbage bool) {
	req.bad = -1
	d := xdr.NewDecoder(args, xdr.Limits{})
	if err := req.tag.UnmarshalXDR(d); err != nil {
		return req, true
	}
	minor, err := d.Uint32()
	if err != nil {
		return req, true
	}
	req.minor = minor
	n, err := d.ArrayLen(maxCompoundOps)
	if err != nil {
		return req, true
	}
	for i := range n {
		if d.Remaining() < 4 {
			return req, true
		}
		opnum := nfs4.NfsOpnum4(int32(binary.BigEndian.Uint32(args[d.Offset():]))) //nolint:gosec // opcodes are small
		if _, ok := failResop(opnum, 0); !ok || opnum == nfs4.OP_ILLEGAL {
			req.bad, req.badOp, req.badStatus = i, opnum, nfs4.NFS4ERR_OP_ILLEGAL
			return req, false
		}
		var op nfs4.NfsArgop4
		if err := op.UnmarshalXDR(d); err != nil {
			if errors.Is(err, xdr.ErrShortBuffer) {
				return req, true // the request ends inside an operation
			}
			req.bad, req.badOp, req.badStatus = i, opnum, nfs4.NFS4ERR_BADXDR
			return req, false
		}
		req.ops = append(req.ops, op)
	}
	return req, d.Remaining() != 0
}

// cctx is the state of one COMPOUND execution. The server lock is held for
// its whole lifetime.
type cctx struct {
	s       *Server
	cn      *conn
	minor   uint32
	nops    int
	cur     *node
	saved   *node
	sess    *session
	client  *client // session's client (4.1+)
	replay  []byte  // set by SEQUENCE when the request is a replay
	slot    *slot
	cache   bool // SEQUENCE asked for the reply to be cached
	noCache bool // the session was destroyed, do not cache
	reqSize int
	digest  [32]byte
}

// compound executes one COMPOUND call and returns the encoded results.
func (s *Server) compound(cn *conn, args []byte, reqSize int) (res []byte, garbage bool) {
	req, garbage := decodeRequest(args)
	if garbage {
		return nil, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opts.Clock()
	s.st.compounds++
	s.reap(now)

	var out nfs4.COMPOUND4res
	out.Tag = req.tag
	switch {
	case !s.minors[req.minor] || s.faults.takeMinorMismatch(req.minor):
		out.Status = nfs4.NFS4ERR_MINOR_VERS_MISMATCH
		return encodeRes(&out), false
	case s.faults.takeDelayCompound():
		out.Status = nfs4.NFS4ERR_DELAY
		return encodeRes(&out), false
	}

	c := &cctx{s: s, cn: cn, minor: req.minor, nops: len(req.ops), reqSize: reqSize}
	if req.minor >= minor41 {
		c.digest = sha256.Sum256(args)
	}
	total := len(req.ops)
	if req.bad >= 0 {
		total++
	}
	out.Status = nfs4.NFS4_OK
	for i := range total {
		var r nfs4.NfsResop4
		var st nfs4.Nfsstat4
		if i == req.bad {
			r, st = c.bad(req)
		} else {
			op := &req.ops[i]
			r, st = c.exec(i, op)
		}
		if c.replay != nil {
			return c.replay, false
		}
		out.Resarray = append(out.Resarray, r)
		if st != nfs4.NFS4_OK {
			out.Status = st
			break
		}
	}
	res = encodeRes(&out)
	res = c.limitSize(&out, res)
	if c.slot != nil && !c.noCache {
		c.slot.reply = nil
		if c.cache {
			c.slot.reply = res
		}
		c.slot.digest = c.digest
	}
	return res, false
}

func encodeRes(r *nfs4.COMPOUND4res) []byte {
	var e xdr.Encoder
	if err := r.MarshalXDR(&e); err != nil {
		// A result the generated encoder rejects is a bug in this package.
		panic("nfstest: encode COMPOUND4res: " + err.Error())
	}
	return e.Bytes()
}

// limitSize replaces the last result with REP_TOO_BIG, or REP_TOO_BIG_TO_CACHE,
// when the encoded reply does not fit what the session negotiated.
func (c *cctx) limitSize(out *nfs4.COMPOUND4res, res []byte) []byte {
	if c.sess == nil || len(out.Resarray) == 0 {
		return res
	}
	var st nfs4.Nfsstat4
	switch {
	case uint32(len(res)+rpcReplyOverhead) > uint32(c.sess.fore.Maxresponsesize): //nolint:gosec // reply sizes are small
		st = nfs4.NFS4ERR_REP_TOO_BIG
	case c.cache && uint32(len(res)+rpcReplyOverhead) > uint32(c.sess.fore.MaxresponsesizeCached): //nolint:gosec // reply sizes are small
		st = nfs4.NFS4ERR_REP_TOO_BIG_TO_CACHE
	default:
		return res
	}
	last := len(out.Resarray) - 1
	if r, ok := failResop(out.Resarray[last].Resop, st); ok && last > 0 {
		out.Resarray[last] = r
		out.Status = st
		c.cache = false
		return encodeRes(out)
	}
	return res
}

// rpcReplyOverhead is the size of the RPC reply header in front of the
// COMPOUND results.
const rpcReplyOverhead = 24

// bad answers the operation that could not be decoded.
func (c *cctx) bad(req request) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	if req.badStatus == nfs4.NFS4ERR_OP_ILLEGAL {
		return illegal(), nfs4.NFS4ERR_OP_ILLEGAL
	}
	return c.fail(req.badOp, req.badStatus)
}

func illegal() nfs4.NfsResop4 {
	return nfs4.NfsResop4{Resop: nfs4.OP_ILLEGAL, Opillegal: &nfs4.ILLEGAL4res{Status: nfs4.NFS4ERR_OP_ILLEGAL}}
}

// fail returns a result carrying only a status.
func (c *cctx) fail(op nfs4.NfsOpnum4, st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	r, ok := failResop(op, st)
	if !ok {
		return illegal(), nfs4.NFS4ERR_OP_ILLEGAL
	}
	return r, st
}

// opMinor is the lowest minor version that defines op.
func opMinor(op nfs4.NfsOpnum4) uint32 {
	switch {
	case op < nfs4.OP_BACKCHANNEL_CTL:
		return minor40
	case op < nfs4.OP_ALLOCATE:
		return minor41
	}
	return minor42
}

// exec runs operation i of the compound.
func (c *cctx) exec(i int, op *nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	num := op.Argop
	c.s.st.opCount[num]++
	if opMinor(num) > c.minor {
		return illegal(), nfs4.NFS4ERR_OP_ILLEGAL
	}
	if c.minor >= minor41 {
		if st := c.sessionGate(i, num); st != nfs4.NFS4_OK {
			return c.fail(num, st)
		}
	}
	if c.s.faults.takeDelayOp(num) {
		return c.fail(num, nfs4.NFS4ERR_DELAY)
	}
	if st, ok := c.s.faults.takeFailOp(num); ok {
		return c.fail(num, st)
	}
	r, st := c.dispatch(op)
	if st != nfs4.NFS4_OK {
		c.s.opts.Logf("nfstest: %v -> %v", num, st)
	}
	return r, st
}

// sessionGate enforces the NFSv4.1 rules about SEQUENCE and the operations
// that may appear without one (RFC 8881 section 18.46.3).
func (c *cctx) sessionGate(i int, num nfs4.NfsOpnum4) nfs4.Nfsstat4 {
	if num == nfs4.OP_SEQUENCE {
		if i != 0 {
			return nfs4.NFS4ERR_SEQUENCE_POS
		}
		return nfs4.NFS4_OK
	}
	if c.sess != nil {
		return nfs4.NFS4_OK
	}
	if i != 0 {
		return nfs4.NFS4ERR_OP_NOT_IN_SESSION
	}
	switch num {
	case nfs4.OP_EXCHANGE_ID, nfs4.OP_CREATE_SESSION, nfs4.OP_DESTROY_SESSION, nfs4.OP_BIND_CONN_TO_SESSION:
		if c.nops > 1 {
			return nfs4.NFS4ERR_NOT_ONLY_OP
		}
		return nfs4.NFS4_OK
	case nfs4.OP_DESTROY_CLIENTID:
		return nfs4.NFS4_OK
	}
	return nfs4.NFS4ERR_OP_NOT_IN_SESSION
}
