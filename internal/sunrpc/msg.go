package sunrpc

import (
	"fmt"

	"github.com/beatglow/fs/internal/xdr"
)

// Protocol constants from RFC 5531 and rpc_prot.x.
const (
	rpcVersion = 2

	msgCall  = 0
	msgReply = 1

	replyAccepted = 0
	replyDenied   = 1

	acceptSuccess = 0

	// maxAuthBody is the declared maximum of opaque_auth.body (RFC 5531 §8.2).
	maxAuthBody = 400

	// AuthSys limits from authsys_parms (RFC 5531 Appendix A).
	maxMachineName = 255
	maxGIDs        = 16
)

// Authentication flavors (RFC 5531 §8.2).
const (
	FlavorNone uint32 = 0 // AUTH_NONE
	FlavorSys  uint32 = 1 // AUTH_SYS
)

// Cred is an opaque_auth: an authentication flavor and its opaque body. The
// zero value is not valid for sending; use [AuthNone] or [AuthSys].
type Cred struct {
	Flavor uint32
	Body   []byte // at most 400 bytes
}

// AuthNone returns the AUTH_NONE credential, which carries no identity.
func AuthNone() Cred { return Cred{Flavor: FlavorNone} }

// AuthSys returns an AUTH_SYS credential (RFC 5531 Appendix A). stamp is an
// arbitrary value the client may choose, machine is the caller's host name,
// and uid, gid and gids identify the user and its groups.
//
// It returns an error wrapping [xdr.ErrTooLarge] if machine is longer than
// 255 bytes, there are more than 16 gids, or the encoded body exceeds the
// 400 bytes allowed for an opaque_auth body.
func AuthSys(stamp uint32, machine string, uid, gid uint32, gids []uint32) (Cred, error) {
	e := xdr.NewEncoder(nil)
	e.Uint32(stamp)
	if err := e.String(machine, maxMachineName); err != nil {
		return Cred{}, fmt.Errorf("sunrpc: auth_sys machine name: %w", err)
	}
	e.Uint32(uid)
	e.Uint32(gid)
	if err := e.ArrayLen(len(gids), maxGIDs); err != nil {
		return Cred{}, fmt.Errorf("sunrpc: auth_sys gids: %w", err)
	}
	for _, g := range gids {
		e.Uint32(g)
	}
	if e.Len() > maxAuthBody {
		return Cred{}, fmt.Errorf("sunrpc: auth_sys body of %d bytes, max %d: %w", e.Len(), maxAuthBody, xdr.ErrTooLarge)
	}
	return Cred{Flavor: FlavorSys, Body: e.Bytes()}, nil
}

func encodeAuth(e *xdr.Encoder, flavor uint32, body []byte) error {
	e.Uint32(flavor)
	if err := e.Opaque(body, maxAuthBody); err != nil {
		return fmt.Errorf("sunrpc: opaque_auth body: %w", err)
	}
	return nil
}

// encodeCallHeader appends the rpc_msg header of a CALL, including cred and
// an AUTH_NONE verifier. Procedure arguments follow it directly.
func encodeCallHeader(e *xdr.Encoder, xid, prog, vers, proc uint32, cred Cred) error {
	e.Uint32(xid)
	e.Uint32(msgCall)
	e.Uint32(rpcVersion)
	e.Uint32(prog)
	e.Uint32(vers)
	e.Uint32(proc)
	if err := encodeAuth(e, cred.Flavor, cred.Body); err != nil {
		return err
	}
	return encodeAuth(e, FlavorNone, nil)
}

// replyHeader is the decoded part of a reply record that precedes the
// procedure results.
type replyHeader struct {
	xid     uint32
	results []byte // valid only when err is nil
	err     error  // *AcceptError or *RejectError when the call did not succeed
}

// peekXID returns the XID at the start of a record.
func peekXID(rec []byte) (uint32, error) {
	if len(rec) < 4 {
		return 0, fmt.Errorf("%w: record of %d bytes has no xid", ErrMalformed, len(rec))
	}
	return uint32(rec[0])<<24 | uint32(rec[1])<<16 | uint32(rec[2])<<8 | uint32(rec[3]), nil
}

// decodeReply parses the rpc_msg header of a REPLY record. A returned error
// means the header is malformed; a call-level failure (denied, not
// accepted) is reported in replyHeader.err instead.
func decodeReply(rec []byte) (replyHeader, error) {
	d := xdr.NewDecoder(rec, xdr.Limits{MaxOpaque: maxAuthBody})
	h, err := decodeReplyFrom(d)
	if err != nil {
		return replyHeader{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if h.err == nil {
		h.results = rec[d.Offset():]
	}
	return h, nil
}

func decodeReplyFrom(d *xdr.Decoder) (replyHeader, error) {
	var h replyHeader
	var err error
	if h.xid, err = d.Uint32(); err != nil {
		return h, err
	}
	mtype, err := d.Uint32()
	if err != nil {
		return h, err
	}
	if mtype != msgReply {
		return h, fmt.Errorf("message type %d, want REPLY", mtype)
	}
	stat, err := d.Uint32()
	if err != nil {
		return h, err
	}
	switch stat {
	case replyAccepted:
		return decodeAccepted(d, h)
	case replyDenied:
		return decodeDenied(d, h)
	default:
		return h, fmt.Errorf("unknown reply_stat %d", stat)
	}
}

func decodeAccepted(d *xdr.Decoder, h replyHeader) (replyHeader, error) {
	// The verifier is not checked: AUTH_NONE and AUTH_SYS servers send
	// AUTH_NONE, and the transport is the trust boundary here.
	if _, err := d.Uint32(); err != nil {
		return h, err
	}
	if _, err := d.Opaque(maxAuthBody); err != nil {
		return h, err
	}
	stat, err := d.Uint32()
	if err != nil {
		return h, err
	}
	switch stat {
	case acceptSuccess:
	case ProgMismatch:
		ae := &AcceptError{Stat: stat}
		if ae.Low, err = d.Uint32(); err != nil {
			return h, err
		}
		if ae.High, err = d.Uint32(); err != nil {
			return h, err
		}
		h.err = ae
	case ProgUnavail, ProcUnavail, GarbageArgs, SystemErr:
		h.err = &AcceptError{Stat: stat}
	default:
		return h, fmt.Errorf("unknown accept_stat %d", stat)
	}
	return h, nil
}

func decodeDenied(d *xdr.Decoder, h replyHeader) (replyHeader, error) {
	stat, err := d.Uint32()
	if err != nil {
		return h, err
	}
	re := &RejectError{Stat: stat}
	switch stat {
	case RPCMismatch:
		if re.Low, err = d.Uint32(); err != nil {
			return h, err
		}
		if re.High, err = d.Uint32(); err != nil {
			return h, err
		}
	case AuthError:
		if re.AuthStat, err = d.Uint32(); err != nil {
			return h, err
		}
	default:
		return h, fmt.Errorf("unknown reject_stat %d", stat)
	}
	h.err = re
	return h, nil
}
