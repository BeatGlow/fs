package nfs3

import (
	"fmt"

	"github.com/BeatGlow/fs/internal/xdr"
)

// DecodeArgs decodes the arguments of a call, as a server sees them: the
// bytes after the RPC header. T is the generated argument type of the
// procedure, for example GETATTR3args, or Dirpath for MOUNTPROC3_MNT and
// MOUNTPROC3_UMNT, or Mapping for PMAPPROC_GETPORT.
//
// Opaques and strings longer than [MaxArgBytes] are rejected, and so is
// anything left after the arguments. Both failures wrap xdr.ErrTooLarge or
// xdr.ErrInvalid, which a server answers with GARBAGE_ARGS.
func DecodeArgs[T any, P interface {
	*T
	xdr.Unmarshaler
}](b []byte) (*T, error) {
	d := xdr.NewDecoder(b, xdr.Limits{MaxOpaque: MaxArgBytes, MaxArray: MaxAuthFlavors})
	v := new(T)
	if err := P(v).UnmarshalXDR(d); err != nil {
		return nil, err
	}
	if n := d.Remaining(); n > 0 {
		return nil, fmt.Errorf("nfs3: %d bytes after the arguments: %w", n, xdr.ErrInvalid)
	}
	return v, nil
}

// EncodeResult encodes the result of a procedure, as a server sends it: the
// bytes after the RPC reply header. A nil m encodes nothing, for the NULL
// procedures.
func EncodeResult(m xdr.Marshaler) ([]byte, error) {
	if m == nil {
		return nil, nil
	}
	var e xdr.Encoder
	if err := m.MarshalXDR(&e); err != nil {
		return nil, err
	}
	return e.Bytes(), nil
}

// ErrorResult returns the result with which a server answers NFS procedure
// proc (NFSPROC3_*) with the failure status st. attr, if not nil, is sent as
// the post-operation attributes of the object, or of the directory for
// LOOKUP, READDIR and READDIRPLUS. It reports false for a procedure that
// this package does not cover, for NULL, which has no failure result, and for
// st NFS3_OK.
func ErrorResult(proc uint32, st Nfsstat3, attr *Fattr3) (xdr.Marshaler, bool) {
	if st == NFS3_OK {
		return nil, false
	}
	post := PostAttr(attr)
	switch proc {
	case NFSPROC3_GETATTR:
		return &GETATTR3res{Status: st}, true
	case NFSPROC3_LOOKUP:
		return &LOOKUP3res{Status: st, Resfail: &LOOKUP3resfail{Attributes: post}}, true
	case NFSPROC3_ACCESS:
		return &ACCESS3res{Status: st, Resfail: &ACCESS3resfail{Attributes: post}}, true
	case NFSPROC3_READLINK:
		return &READLINK3res{Status: st, Resfail: &READLINK3resfail{Attributes: post}}, true
	case NFSPROC3_READ:
		return &READ3res{Status: st, Resfail: &READ3resfail{Attributes: post}}, true
	case NFSPROC3_READDIR:
		return &READDIR3res{Status: st, Resfail: &READDIR3resfail{Attributes: post}}, true
	case NFSPROC3_READDIRPLUS:
		return &READDIRPLUS3res{Status: st, Resfail: &READDIRPLUS3resfail{Attributes: post}}, true
	case NFSPROC3_FSSTAT:
		return &FSSTAT3res{Status: st, Resfail: &FSSTAT3resfail{Attributes: post}}, true
	case NFSPROC3_FSINFO:
		return &FSINFO3res{Status: st, Resfail: &FSINFO3resfail{Attributes: post}}, true
	case NFSPROC3_PATHCONF:
		return &PATHCONF3res{Status: st, Resfail: &PATHCONF3resfail{Attributes: post}}, true
	}
	return nil, false
}
