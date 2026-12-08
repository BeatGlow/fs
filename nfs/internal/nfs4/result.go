package nfs4

import (
	"fmt"
	"strings"
)

// OpError is a failed operation in a COMPOUND reply.
type OpError struct {
	Index  int // position in the request; -1 for a compound-level failure
	Op     NfsOpnum4
	Status Nfsstat4
}

// Error implements error.
func (e *OpError) Error() string {
	if e.Index < 0 {
		return fmt.Sprintf("nfs4: compound failed: %v", e.Status)
	}
	return fmt.Sprintf("nfs4: %s (operation %d) failed: %v", e.OpName(), e.Index, e.Status)
}

// OpName returns the operation name without the OP_ prefix, for example
// "LOOKUP".
func (e *OpError) OpName() string { return strings.TrimPrefix(e.Op.String(), "OP_") }

// Retryable reports whether the server asked the client to try again:
// NFS4ERR_DELAY and NFS4ERR_GRACE.
func (s Nfsstat4) Retryable() bool { return s == NFS4ERR_DELAY || s == NFS4ERR_GRACE }

// Err returns nil when the compound succeeded, and otherwise an [*OpError]
// for the failed operation.
func (r *Result) Err() error {
	if r.Status == NFS4_OK {
		return nil
	}
	if n := len(r.Ops); n > 0 {
		return &OpError{Index: n - 1, Op: r.Ops[n-1].Resop, Status: r.Status}
	}
	return &OpError{Index: -1, Status: r.Status}
}

// op returns result i after checking that it exists, is operation want and
// succeeded. The second return is the operation's own status.
func (r *Result) op(i int, want NfsOpnum4) (*NfsResop4, error) {
	if i < 0 || i >= len(r.Ops) {
		if err := r.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("nfs4: no result at index %d (have %d)", i, len(r.Ops))
	}
	op := &r.Ops[i]
	if op.Resop != want {
		return nil, fmt.Errorf("nfs4: result %d is %v, want %v", i, op.Resop, want)
	}
	return op, nil
}

func opErr(i int, op NfsOpnum4, st Nfsstat4) error {
	if st == NFS4_OK {
		return nil
	}
	return &OpError{Index: i, Op: op, Status: st}
}

var errNoBody = fmt.Errorf("nfs4: successful result without body")

// OpStatus returns the error of result i for operations without a result
// body (PUTFH, LOOKUP, SAVEFH and so on), after checking its opcode.
func (r *Result) OpStatus(i int, want NfsOpnum4) error {
	op, err := r.op(i, want)
	if err != nil {
		return err
	}
	var st Nfsstat4
	switch want {
	case OP_PUTFH:
		st = op.Opputfh.Status
	case OP_PUTROOTFH:
		st = op.Opputrootfh.Status
	case OP_LOOKUP:
		st = op.Oplookup.Status
	case OP_LOOKUPP:
		st = op.Oplookupp.Status
	case OP_SAVEFH:
		st = op.Opsavefh.Status
	case OP_RESTOREFH:
		st = op.Oprestorefh.Status
	default:
		return fmt.Errorf("nfs4: %v has a result body", want)
	}
	return opErr(i, want, st)
}

// GetAttr returns the attributes of GETATTR result i.
func (r *Result) GetAttr(i int) (*Fattr4, error) {
	op, err := r.op(i, OP_GETATTR)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_GETATTR, op.Opgetattr.Status); err != nil {
		return nil, err
	}
	if op.Opgetattr.Resok4 == nil {
		return nil, errNoBody
	}
	return &op.Opgetattr.Resok4.Attributes, nil
}

// GetFH returns the file handle of GETFH result i.
func (r *Result) GetFH(i int) ([]byte, error) {
	op, err := r.op(i, OP_GETFH)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_GETFH, op.Opgetfh.Status); err != nil {
		return nil, err
	}
	if op.Opgetfh.Resok4 == nil {
		return nil, errNoBody
	}
	return []byte(op.Opgetfh.Resok4.Object), nil
}

// Read returns the data and end-of-file flag of READ result i.
func (r *Result) Read(i int) (data []byte, eof bool, err error) {
	op, err := r.op(i, OP_READ)
	if err != nil {
		return nil, false, err
	}
	if err := opErr(i, OP_READ, op.Opread.Status); err != nil {
		return nil, false, err
	}
	if op.Opread.Resok4 == nil {
		return nil, false, errNoBody
	}
	return op.Opread.Resok4.Data, op.Opread.Resok4.Eof, nil
}

// ReadDir returns the reply of READDIR result i.
func (r *Result) ReadDir(i int) (*READDIR4resok, error) {
	op, err := r.op(i, OP_READDIR)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_READDIR, op.Opreaddir.Status); err != nil {
		return nil, err
	}
	if op.Opreaddir.Resok4 == nil {
		return nil, errNoBody
	}
	return op.Opreaddir.Resok4, nil
}

// ReadLink returns the target of READLINK result i.
func (r *Result) ReadLink(i int) (string, error) {
	op, err := r.op(i, OP_READLINK)
	if err != nil {
		return "", err
	}
	if err := opErr(i, OP_READLINK, op.Opreadlink.Status); err != nil {
		return "", err
	}
	if op.Opreadlink.Resok4 == nil {
		return "", errNoBody
	}
	return string(op.Opreadlink.Resok4.Link), nil
}

// Access returns the supported and granted masks of ACCESS result i.
func (r *Result) Access(i int) (supported, granted uint32, err error) {
	op, err := r.op(i, OP_ACCESS)
	if err != nil {
		return 0, 0, err
	}
	if err := opErr(i, OP_ACCESS, op.Opaccess.Status); err != nil {
		return 0, 0, err
	}
	if op.Opaccess.Resok4 == nil {
		return 0, 0, errNoBody
	}
	return op.Opaccess.Resok4.Supported, op.Opaccess.Resok4.Access, nil
}
