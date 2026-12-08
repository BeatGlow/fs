package nfs4

// SetClientID adds SETCLIENTID (NFSv4.0). The callback is set to the null
// address, which tells the server that the client has no callback path.
func (c *Compound) SetClientID(verifier [NFS4_VERIFIER_SIZE]byte, id []byte) *Compound {
	return c.add(NfsArgop4{Argop: OP_SETCLIENTID, Opsetclientid: &SETCLIENTID4args{
		Client:   NfsClientId4{Verifier: verifier, Id: id},
		Callback: CbClient4{Program: 0, Location: Netaddr4{RNetid: "tcp", RAddr: "0.0.0.0.0.0"}},
	}})
}

// SetClientIDConfirm adds SETCLIENTID_CONFIRM (NFSv4.0).
func (c *Compound) SetClientIDConfirm(id uint64, confirm [NFS4_VERIFIER_SIZE]byte) *Compound {
	return c.add(NfsArgop4{Argop: OP_SETCLIENTID_CONFIRM, OpsetclientidConfirm: &SETCLIENTIDCONFIRM4args{
		Clientid: Clientid4(id), SetclientidConfirm: confirm,
	}})
}

// Renew adds RENEW (NFSv4.0).
func (c *Compound) Renew(id uint64) *Compound {
	return c.add(NfsArgop4{Argop: OP_RENEW, Oprenew: &RENEW4args{Clientid: Clientid4(id)}})
}

// OpenRead adds OPEN for reading without creating: share access READ, deny
// NONE. For CLAIM_NULL, name is the file below the current directory. For
// CLAIM_FH (4.1 and later) the current file handle is the file and name is
// ignored. seqid is the open-owner sequence ID (ignored by 4.1 servers).
// noDeleg adds WANT_NO_DELEG, which only 4.1 and later understand.
func (c *Compound) OpenRead(seqid uint32, clientID uint64, owner []byte, claim OpenClaimType4, name string, noDeleg bool) *Compound {
	access := uint32(OPEN4_SHARE_ACCESS_READ)
	if noDeleg {
		access |= OPEN4_SHARE_ACCESS_WANT_NO_DELEG
	}
	args := &OPEN4args{
		Seqid:       Seqid4(seqid),
		ShareAccess: access,
		ShareDeny:   OPEN4_SHARE_DENY_NONE,
		Owner:       OpenOwner4{Clientid: Clientid4(clientID), Owner: owner},
		Openhow:     Openflag4{Opentype: OPEN4_NOCREATE},
		Claim:       OpenClaim4{Claim: claim},
	}
	switch claim {
	case CLAIM_NULL:
		if err := ValidName(name); err != nil {
			return c.fail(err)
		}
		args.Claim.File = Component4(name)
	case CLAIM_FH:
	default:
		return c.fail(ErrBadName)
	}
	return c.add(NfsArgop4{Argop: OP_OPEN, Opopen: args})
}

// OpenConfirm adds OPEN_CONFIRM (NFSv4.0).
func (c *Compound) OpenConfirm(st Stateid4, seqid uint32) *Compound {
	return c.add(NfsArgop4{Argop: OP_OPEN_CONFIRM, OpopenConfirm: &OPENCONFIRM4args{OpenStateid: st, Seqid: Seqid4(seqid)}})
}

// Close adds CLOSE.
func (c *Compound) Close(seqid uint32, st Stateid4) *Compound {
	return c.add(NfsArgop4{Argop: OP_CLOSE, Opclose: &CLOSE4args{Seqid: Seqid4(seqid), OpenStateid: st}})
}

// BindConnToSession adds BIND_CONN_TO_SESSION for the fore channel.
func (c *Compound) BindConnToSession(id Sessionid4) *Compound {
	return c.add(NfsArgop4{Argop: OP_BIND_CONN_TO_SESSION, OpbindConnToSession: &BINDCONNTOSESSION4args{Sessid: id, Dir: CDFC4_FORE}})
}

// SetClientID returns the reply of SETCLIENTID result i.
func (r *Result) SetClientID(i int) (*SETCLIENTID4resok, error) {
	op, err := r.op(i, OP_SETCLIENTID)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_SETCLIENTID, op.Opsetclientid.Status); err != nil {
		return nil, err
	}
	if op.Opsetclientid.Resok4 == nil {
		return nil, errNoBody
	}
	return op.Opsetclientid.Resok4, nil
}

// Open returns the reply of OPEN result i.
func (r *Result) Open(i int) (*OPEN4resok, error) {
	op, err := r.op(i, OP_OPEN)
	if err != nil {
		return nil, err
	}
	if err := opErr(i, OP_OPEN, op.Opopen.Status); err != nil {
		return nil, err
	}
	if op.Opopen.Resok4 == nil {
		return nil, errNoBody
	}
	return op.Opopen.Resok4, nil
}

// OpenConfirm returns the stateid of OPEN_CONFIRM result i.
func (r *Result) OpenConfirm(i int) (Stateid4, error) {
	op, err := r.op(i, OP_OPEN_CONFIRM)
	if err != nil {
		return Stateid4{}, err
	}
	if err := opErr(i, OP_OPEN_CONFIRM, op.OpopenConfirm.Status); err != nil {
		return Stateid4{}, err
	}
	if op.OpopenConfirm.Resok4 == nil {
		return Stateid4{}, errNoBody
	}
	return op.OpopenConfirm.Resok4.Stateid, nil
}

// BindConnToSession returns the error, if any, of BIND_CONN_TO_SESSION
// result i.
func (r *Result) BindConnToSession(i int) error {
	op, err := r.op(i, OP_BIND_CONN_TO_SESSION)
	if err != nil {
		return err
	}
	return opErr(i, OP_BIND_CONN_TO_SESSION, op.OpbindConnToSession.Status)
}

// StatusOnly2 is like [Result.StatusOnly] for the operations of 4.0 state
// management: SETCLIENTID_CONFIRM, RENEW and CLOSE.
func (r *Result) StatusOnly2(i int, want NfsOpnum4) error {
	op, err := r.op(i, want)
	if err != nil {
		return err
	}
	switch want {
	case OP_SETCLIENTID_CONFIRM:
		return opErr(i, want, op.OpsetclientidConfirm.Status)
	case OP_RENEW:
		return opErr(i, want, op.Oprenew.Status)
	case OP_CLOSE:
		return opErr(i, want, op.Opclose.Status)
	}
	return opErr(i, want, NFS4ERR_NOTSUPP)
}
