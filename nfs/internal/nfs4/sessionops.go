package nfs4

import (
	"fmt"
	"slices"
)

// Err returns the first argument error remembered by the builder, or nil.
func (c *Compound) Err() error { return c.err }

// WithSequence returns a copy of c with a SEQUENCE operation in front. The
// copy shares nothing mutable with c, so c stays usable for a retry on
// another slot. The tag and minor version carry over.
func (c *Compound) WithSequence(args SEQUENCE4args) *Compound {
	ops := make([]NfsArgop4, 0, len(c.ops)+1)
	ops = append(ops, NfsArgop4{Argop: OP_SEQUENCE, Opsequence: &args})
	ops = append(ops, c.ops...)
	return &Compound{Tag: c.Tag, Minor: c.Minor, ops: ops, err: c.err}
}

// Sequence adds SEQUENCE. The session layer prepends it to every compound
// of a 4.1 or later session; use it directly only for SEQUENCE-only
// compounds.
func (c *Compound) Sequence(args SEQUENCE4args) *Compound {
	return c.add(NfsArgop4{Argop: OP_SEQUENCE, Opsequence: &args})
}

// ExchangeID adds EXCHANGE_ID.
func (c *Compound) ExchangeID(args EXCHANGEID4args) *Compound {
	return c.add(NfsArgop4{Argop: OP_EXCHANGE_ID, OpexchangeId: &args})
}

// CreateSession adds CREATE_SESSION.
func (c *Compound) CreateSession(args CREATESESSION4args) *Compound {
	return c.add(NfsArgop4{Argop: OP_CREATE_SESSION, OpcreateSession: &args})
}

// DestroySession adds DESTROY_SESSION.
func (c *Compound) DestroySession(id Sessionid4) *Compound {
	return c.add(NfsArgop4{Argop: OP_DESTROY_SESSION, OpdestroySession: &DESTROYSESSION4args{Sessionid: id}})
}

// DestroyClientID adds DESTROY_CLIENTID.
func (c *Compound) DestroyClientID(id Clientid4) *Compound {
	return c.add(NfsArgop4{Argop: OP_DESTROY_CLIENTID, OpdestroyClientid: &DESTROYCLIENTID4args{Clientid: id}})
}

// ReclaimComplete adds RECLAIM_COMPLETE. oneFS is rca_one_fs.
func (c *Compound) ReclaimComplete(oneFS bool) *Compound {
	return c.add(NfsArgop4{Argop: OP_RECLAIM_COMPLETE, OpreclaimComplete: &RECLAIMCOMPLETE4args{OneFs: oneFS}})
}

// SecInfoNoName adds SECINFO_NO_NAME with the given style.
func (c *Compound) SecInfoNoName(style SecinfoStyle4) *Compound {
	return c.add(NfsArgop4{Argop: OP_SECINFO_NO_NAME, OpsecinfoNoName: SECINFONONAME4args(style)})
}

// ReadPlus adds READ_PLUS (NFSv4.2).
func (c *Compound) ReadPlus(st Stateid4, off uint64, n uint32) *Compound {
	return c.add(NfsArgop4{Argop: OP_READ_PLUS, OpreadPlus: &READPLUS4args{Stateid: st, Offset: Offset4(off), Count: Count4(n)}})
}

// Sequence returns the reply of SEQUENCE result i.
func (r *Result) Sequence(i int) (*SEQUENCE4resok, error) {
	op, err := r.op(i, OP_SEQUENCE)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_SEQUENCE, op.Opsequence.Status); err != nil {
		return nil, err
	}
	if op.Opsequence.Resok4 == nil {
		return nil, errNoBody
	}
	return op.Opsequence.Resok4, nil
}

// ExchangeID returns the reply of EXCHANGE_ID result i.
func (r *Result) ExchangeID(i int) (*EXCHANGEID4resok, error) {
	op, err := r.op(i, OP_EXCHANGE_ID)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_EXCHANGE_ID, op.OpexchangeId.Status); err != nil {
		return nil, err
	}
	if op.OpexchangeId.Resok4 == nil {
		return nil, errNoBody
	}
	return op.OpexchangeId.Resok4, nil
}

// CreateSession returns the reply of CREATE_SESSION result i.
func (r *Result) CreateSession(i int) (*CREATESESSION4resok, error) {
	op, err := r.op(i, OP_CREATE_SESSION)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_CREATE_SESSION, op.OpcreateSession.Status); err != nil {
		return nil, err
	}
	if op.OpcreateSession.Resok4 == nil {
		return nil, errNoBody
	}
	return op.OpcreateSession.Resok4, nil
}

// SecInfoNoName returns the flavors of SECINFO_NO_NAME result i.
func (r *Result) SecInfoNoName(i int) ([]Secinfo4, error) {
	op, err := r.op(i, OP_SECINFO_NO_NAME)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_SECINFO_NO_NAME, op.OpsecinfoNoName.Status); err != nil {
		return nil, err
	}
	return op.OpsecinfoNoName.Resok4, nil
}

// SecInfo returns the flavors of SECINFO result i.
func (r *Result) SecInfo(i int) ([]Secinfo4, error) {
	op, err := r.op(i, OP_SECINFO)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_SECINFO, op.Opsecinfo.Status); err != nil {
		return nil, err
	}
	return op.Opsecinfo.Resok4, nil
}

// ReadPlus returns the reply of READ_PLUS result i.
func (r *Result) ReadPlus(i int) (*ReadPlusRes4, error) {
	op, err := r.op(i, OP_READ_PLUS)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_READ_PLUS, op.OpreadPlus.Status); err != nil {
		return nil, err
	}
	if op.OpreadPlus.Resok4 == nil {
		return nil, errNoBody
	}
	return op.OpreadPlus.Resok4, nil
}

// StatusOnly returns the error of result i for operations whose reply is
// only a status: RECLAIM_COMPLETE, DESTROY_SESSION and DESTROY_CLIENTID.
func (r *Result) StatusOnly(i int, want NfsOpnum4) error {
	op, err := r.op(i, want)
	if err != nil {
		return err
	}
	switch want {
	case OP_RECLAIM_COMPLETE:
		return opErr(i, want, op.OpreclaimComplete.Status)
	case OP_DESTROY_SESSION:
		return opErr(i, want, op.OpdestroySession.Status)
	case OP_DESTROY_CLIENTID:
		return opErr(i, want, op.OpdestroyClientid.Status)
	}
	return fmt.Errorf("nfs4: %v is not a status-only result", want)
}

// HasOp reports whether the compound contains any of the operations in ops.
// It looks at the operations in place; [Compound.Ops] would copy them.
func (c *Compound) HasOp(ops ...NfsOpnum4) bool {
	for i := range c.ops {
		if slices.Contains(ops, c.ops[i].Argop) {
			return true
		}
	}
	return false
}

// Ops returns a copy of the operations added so far, in request order.
func (c *Compound) Ops() []NfsArgop4 { return slices.Clone(c.ops) }
