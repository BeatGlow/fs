package nfs4

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TestBuildersSetOperation checks that each builder appends one operation
// with the opcode and arguments it documents, and that the operation
// survives an encode and decode.
func TestBuildersSetOperation(t *testing.T) {
	t.Parallel()
	sid := Sessionid4{1, 2, 3}
	st := Stateid4{Seqid: 4}
	verf := [NFS4_VERIFIER_SIZE]byte{9, 8}
	tests := []struct {
		name  string
		build func(c *Compound) *Compound
		op    NfsOpnum4
		check func(t *testing.T, a NfsArgop4)
	}{
		{"Sequence", func(c *Compound) *Compound {
			return c.Sequence(SEQUENCE4args{Sessionid: sid, Sequenceid: 5, Slotid: 1, Cachethis: true})
		}, OP_SEQUENCE, func(t *testing.T, a NfsArgop4) {
			if v := a.Opsequence; v.Sessionid != sid || v.Sequenceid != 5 || v.Slotid != 1 || !v.Cachethis {
				t.Errorf("args = %+v", v)
			}
		}},
		{"ExchangeID", func(c *Compound) *Compound {
			return c.ExchangeID(EXCHANGEID4args{Clientowner: ClientOwner4{Ownerid: []byte("me")}, Flags: 7})
		}, OP_EXCHANGE_ID, func(t *testing.T, a NfsArgop4) {
			if v := a.OpexchangeId; v.Flags != 7 || string(v.Clientowner.Ownerid) != "me" {
				t.Errorf("args = %+v", v)
			}
		}},
		{"CreateSession", func(c *Compound) *Compound {
			return c.CreateSession(CREATESESSION4args{Clientid: 11, Sequence: 2})
		}, OP_CREATE_SESSION, func(t *testing.T, a NfsArgop4) {
			if v := a.OpcreateSession; v.Clientid != 11 || v.Sequence != 2 {
				t.Errorf("args = %+v", v)
			}
		}},
		{"DestroySession", func(c *Compound) *Compound { return c.DestroySession(sid) },
			OP_DESTROY_SESSION, func(t *testing.T, a NfsArgop4) {
				if a.OpdestroySession.Sessionid != sid {
					t.Errorf("args = %+v", a.OpdestroySession)
				}
			}},
		{"DestroyClientID", func(c *Compound) *Compound { return c.DestroyClientID(77) },
			OP_DESTROY_CLIENTID, func(t *testing.T, a NfsArgop4) {
				if a.OpdestroyClientid.Clientid != 77 {
					t.Errorf("args = %+v", a.OpdestroyClientid)
				}
			}},
		{"ReclaimComplete", func(c *Compound) *Compound { return c.ReclaimComplete(true) },
			OP_RECLAIM_COMPLETE, func(t *testing.T, a NfsArgop4) {
				if !a.OpreclaimComplete.OneFs {
					t.Errorf("args = %+v", a.OpreclaimComplete)
				}
			}},
		{"SecInfoNoName", func(c *Compound) *Compound { return c.SecInfoNoName(SECINFO_STYLE4_PARENT) },
			OP_SECINFO_NO_NAME, func(t *testing.T, a NfsArgop4) {
				if SecinfoStyle4(a.OpsecinfoNoName) != SECINFO_STYLE4_PARENT {
					t.Errorf("style = %v", a.OpsecinfoNoName)
				}
			}},
		{"ReadPlus", func(c *Compound) *Compound { return c.ReadPlus(st, 4096, 512) },
			OP_READ_PLUS, func(t *testing.T, a NfsArgop4) {
				if v := a.OpreadPlus; v.Stateid != st || v.Offset != 4096 || v.Count != 512 {
					t.Errorf("args = %+v", v)
				}
			}},
		{"SetClientID", func(c *Compound) *Compound { return c.SetClientID(verf, []byte("id")) },
			OP_SETCLIENTID, func(t *testing.T, a NfsArgop4) {
				v := a.Opsetclientid
				if v.Client.Verifier != verf || string(v.Client.Id) != "id" {
					t.Errorf("client = %+v", v.Client)
				}
				if v.Callback.Program != 0 || v.Callback.Location.RAddr != "0.0.0.0.0.0" || v.Callback.Location.RNetid != "tcp" {
					t.Errorf("callback = %+v, want the null address", v.Callback)
				}
			}},
		{"SetClientIDConfirm", func(c *Compound) *Compound { return c.SetClientIDConfirm(42, verf) },
			OP_SETCLIENTID_CONFIRM, func(t *testing.T, a NfsArgop4) {
				if v := a.OpsetclientidConfirm; v.Clientid != 42 || v.SetclientidConfirm != verf {
					t.Errorf("args = %+v", v)
				}
			}},
		{"Renew", func(c *Compound) *Compound { return c.Renew(42) },
			OP_RENEW, func(t *testing.T, a NfsArgop4) {
				if a.Oprenew.Clientid != 42 {
					t.Errorf("args = %+v", a.Oprenew)
				}
			}},
		{"OpenConfirm", func(c *Compound) *Compound { return c.OpenConfirm(st, 6) },
			OP_OPEN_CONFIRM, func(t *testing.T, a NfsArgop4) {
				if v := a.OpopenConfirm; v.OpenStateid != st || v.Seqid != 6 {
					t.Errorf("args = %+v", v)
				}
			}},
		{"Close", func(c *Compound) *Compound { return c.Close(8, st) },
			OP_CLOSE, func(t *testing.T, a NfsArgop4) {
				if v := a.Opclose; v.OpenStateid != st || v.Seqid != 8 {
					t.Errorf("args = %+v", v)
				}
			}},
		{"BindConnToSession", func(c *Compound) *Compound { return c.BindConnToSession(sid) },
			OP_BIND_CONN_TO_SESSION, func(t *testing.T, a NfsArgop4) {
				if v := a.OpbindConnToSession; v.Sessid != sid || v.Dir != CDFC4_FORE {
					t.Errorf("args = %+v", v)
				}
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := tt.build(&Compound{})
			if c.Err() != nil || c.Len() != 1 {
				t.Fatalf("Err = %v, Len = %d, want nil and 1", c.Err(), c.Len())
			}
			ops := c.Ops()
			if ops[0].Argop != tt.op {
				t.Fatalf("opcode = %v, want %v", ops[0].Argop, tt.op)
			}
			tt.check(t, ops[0])
			if !c.HasOp(tt.op) || c.HasOp(OP_LOOKUP) {
				t.Errorf("HasOp(%v) = %v, HasOp(LOOKUP) = %v", tt.op, c.HasOp(tt.op), c.HasOp(OP_LOOKUP))
			}
			roundTrip(t, ops[0])
		})
	}
}

func TestOpenRead(t *testing.T) {
	t.Parallel()
	owner := []byte("owner")
	tests := []struct {
		name     string
		claim    OpenClaimType4
		file     string
		noDeleg  bool
		wantErr  error
		wantAcc  uint32
		wantFile string
	}{
		{"null claim", CLAIM_NULL, "f.txt", false, nil, OPEN4_SHARE_ACCESS_READ, "f.txt"},
		{"no delegation", CLAIM_NULL, "f", true, nil, OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_NO_DELEG, "f"},
		{"claim fh ignores the name", CLAIM_FH, "ignored/..", false, nil, OPEN4_SHARE_ACCESS_READ, ""},
		{"bad name", CLAIM_NULL, "a/b", false, ErrBadName, 0, ""},
		{"empty name", CLAIM_NULL, "", false, ErrBadName, 0, ""},
		{"unsupported claim", CLAIM_PREVIOUS, "f", false, ErrBadName, 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := (&Compound{}).OpenRead(3, 99, owner, tt.claim, tt.file, tt.noDeleg)
			if tt.wantErr != nil {
				if !errors.Is(c.Err(), tt.wantErr) || c.Len() != 0 {
					t.Fatalf("Err = %v, Len = %d, want %v and 0", c.Err(), c.Len(), tt.wantErr)
				}
				return
			}
			if c.Err() != nil || c.Len() != 1 {
				t.Fatalf("Err = %v, Len = %d", c.Err(), c.Len())
			}
			o := c.Ops()[0]
			a := o.Opopen
			if o.Argop != OP_OPEN || a.Seqid != 3 || a.ShareAccess != tt.wantAcc || a.ShareDeny != OPEN4_SHARE_DENY_NONE {
				t.Errorf("op = %v, args = %+v", o.Argop, a)
			}
			if a.Owner.Clientid != 99 || string(a.Owner.Owner) != "owner" || a.Openhow.Opentype != OPEN4_NOCREATE {
				t.Errorf("owner/openhow = %+v / %+v", a.Owner, a.Openhow)
			}
			if a.Claim.Claim != tt.claim || string(a.Claim.File) != tt.wantFile {
				t.Errorf("claim = %+v", a.Claim)
			}
		})
	}
}

func TestBuilderKeepsFirstError(t *testing.T) {
	t.Parallel()
	c := (&Compound{}).Lookup("a/b").OpenRead(1, 1, nil, CLAIM_PREVIOUS, "x", false).PutRootFH()
	if !errors.Is(c.Err(), ErrBadName) {
		t.Fatalf("Err = %v, want ErrBadName", c.Err())
	}
	if c.Len() != 1 || !c.HasOp(OP_PUTROOTFH) {
		t.Errorf("Len = %d: good operations after an error must still be added", c.Len())
	}
}

func TestWithSequence(t *testing.T) {
	t.Parallel()
	base := &Compound{Tag: "t", Minor: 2}
	base.PutRootFH().GetFH()
	args := SEQUENCE4args{Sessionid: Sessionid4{1}, Sequenceid: 9, Slotid: 3}
	seq := base.WithSequence(args)
	if seq.Tag != "t" || seq.Minor != 2 || seq.Len() != 3 {
		t.Fatalf("copy = tag %q minor %d len %d", seq.Tag, seq.Minor, seq.Len())
	}
	ops := seq.Ops()
	if ops[0].Argop != OP_SEQUENCE || *ops[0].Opsequence != args || ops[1].Argop != OP_PUTROOTFH || ops[2].Argop != OP_GETFH {
		t.Errorf("order = %v %v %v, want SEQUENCE PUTROOTFH GETFH", ops[0].Argop, ops[1].Argop, ops[2].Argop)
	}
	// The original is untouched and a retry can add a different SEQUENCE.
	if base.Len() != 2 || base.HasOp(OP_SEQUENCE) {
		t.Errorf("original changed: len %d, has SEQUENCE %v", base.Len(), base.HasOp(OP_SEQUENCE))
	}
	other := base.WithSequence(SEQUENCE4args{Slotid: 4})
	if other.Ops()[0].Opsequence.Slotid != 4 || seq.Ops()[0].Opsequence.Slotid != 3 {
		t.Error("copies share their SEQUENCE arguments")
	}
	// A builder error carries over.
	bad := (&Compound{}).Lookup("").WithSequence(args)
	if !errors.Is(bad.Err(), ErrBadName) {
		t.Errorf("Err of copy = %v, want ErrBadName", bad.Err())
	}
}

// accessor describes one Result method: how to build a result for an
// operation, and what the method returns for a good one.
type accessor struct {
	name string
	op   NfsOpnum4
	// mk builds the result with the given status; withBody says whether a
	// successful result carries its body.
	mk   func(st Nfsstat4, withBody bool) NfsResop4
	call func(r *Result, i int) (any, error)
	want any
	// noBody is true for results whose success needs no separate body.
	noBody bool
}

func accessors() []accessor {
	sid := Sessionid4{5}
	stid := Stateid4{Seqid: 3}
	flavors := SECINFO4resok{{Flavor: 1}, {Flavor: 6}}
	return []accessor{
		{name: "Sequence", op: OP_SEQUENCE, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &SEQUENCE4res{Status: st}
			if b {
				r.Resok4 = &SEQUENCE4resok{Sessionid: sid, Sequenceid: 2}
			}
			return NfsResop4{Resop: OP_SEQUENCE, Opsequence: r}
		}, call: func(r *Result, i int) (any, error) { return r.Sequence(i) },
			want: &SEQUENCE4resok{Sessionid: sid, Sequenceid: 2}},
		{name: "ExchangeID", op: OP_EXCHANGE_ID, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &EXCHANGEID4res{Status: st}
			if b {
				r.Resok4 = &EXCHANGEID4resok{Clientid: 12}
			}
			return NfsResop4{Resop: OP_EXCHANGE_ID, OpexchangeId: r}
		}, call: func(r *Result, i int) (any, error) { return r.ExchangeID(i) },
			want: &EXCHANGEID4resok{Clientid: 12}},
		{name: "CreateSession", op: OP_CREATE_SESSION, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &CREATESESSION4res{Status: st}
			if b {
				r.Resok4 = &CREATESESSION4resok{Sessionid: sid}
			}
			return NfsResop4{Resop: OP_CREATE_SESSION, OpcreateSession: r}
		}, call: func(r *Result, i int) (any, error) { return r.CreateSession(i) },
			want: &CREATESESSION4resok{Sessionid: sid}},
		{name: "SecInfoNoName", op: OP_SECINFO_NO_NAME, noBody: true, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &SECINFONONAME4res{Status: st}
			if b {
				r.Resok4 = flavors
			}
			return NfsResop4{Resop: OP_SECINFO_NO_NAME, OpsecinfoNoName: r}
		}, call: func(r *Result, i int) (any, error) { return r.SecInfoNoName(i) },
			want: []Secinfo4(flavors)},
		{name: "SecInfo", op: OP_SECINFO, noBody: true, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &SECINFO4res{Status: st}
			if b {
				r.Resok4 = flavors
			}
			return NfsResop4{Resop: OP_SECINFO, Opsecinfo: r}
		}, call: func(r *Result, i int) (any, error) { return r.SecInfo(i) },
			want: []Secinfo4(flavors)},
		{name: "ReadPlus", op: OP_READ_PLUS, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &READPLUS4res{Status: st}
			if b {
				r.Resok4 = &ReadPlusRes4{Eof: true}
			}
			return NfsResop4{Resop: OP_READ_PLUS, OpreadPlus: r}
		}, call: func(r *Result, i int) (any, error) { return r.ReadPlus(i) },
			want: &ReadPlusRes4{Eof: true}},
		{name: "SetClientID", op: OP_SETCLIENTID, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &SETCLIENTID4res{Status: st}
			if b {
				r.Resok4 = &SETCLIENTID4resok{Clientid: 31}
			}
			return NfsResop4{Resop: OP_SETCLIENTID, Opsetclientid: r}
		}, call: func(r *Result, i int) (any, error) { return r.SetClientID(i) },
			want: &SETCLIENTID4resok{Clientid: 31}},
		{name: "Open", op: OP_OPEN, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &OPEN4res{Status: st}
			if b {
				r.Resok4 = &OPEN4resok{Stateid: stid}
			}
			return NfsResop4{Resop: OP_OPEN, Opopen: r}
		}, call: func(r *Result, i int) (any, error) { return r.Open(i) },
			want: &OPEN4resok{Stateid: stid}},
		{name: "OpenConfirm", op: OP_OPEN_CONFIRM, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &OPENCONFIRM4res{Status: st}
			if b {
				r.Resok4 = &OPENCONFIRM4resok{Stateid: stid}
			}
			return NfsResop4{Resop: OP_OPEN_CONFIRM, OpopenConfirm: r}
		}, call: func(r *Result, i int) (any, error) { return r.OpenConfirm(i) },
			want: stid},
		{name: "GetAttr", op: OP_GETATTR, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &GETATTR4res{Status: st}
			if b {
				r.Resok4 = &GETATTR4resok{Attributes: Fattr4{AttrVals: []byte{1, 2, 3, 4}}}
			}
			return NfsResop4{Resop: OP_GETATTR, Opgetattr: r}
		}, call: func(r *Result, i int) (any, error) { return r.GetAttr(i) },
			want: &Fattr4{AttrVals: []byte{1, 2, 3, 4}}},
		{name: "GetFH", op: OP_GETFH, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &GETFH4res{Status: st}
			if b {
				r.Resok4 = &GETFH4resok{Object: []byte{7, 7}}
			}
			return NfsResop4{Resop: OP_GETFH, Opgetfh: r}
		}, call: func(r *Result, i int) (any, error) { return r.GetFH(i) },
			want: []byte{7, 7}},
		{name: "Read", op: OP_READ, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &READ4res{Status: st}
			if b {
				r.Resok4 = &READ4resok{Eof: true, Data: []byte("xyz")}
			}
			return NfsResop4{Resop: OP_READ, Opread: r}
		}, call: func(r *Result, i int) (any, error) {
			d, eof, err := r.Read(i)
			return [2]any{string(d), eof}, err
		}, want: [2]any{"xyz", true}},
		{name: "ReadDir", op: OP_READDIR, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &READDIR4res{Status: st}
			if b {
				r.Resok4 = &READDIR4resok{Reply: Dirlist4{Eof: true}}
			}
			return NfsResop4{Resop: OP_READDIR, Opreaddir: r}
		}, call: func(r *Result, i int) (any, error) { return r.ReadDir(i) },
			want: &READDIR4resok{Reply: Dirlist4{Eof: true}}},
		{name: "ReadLink", op: OP_READLINK, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &READLINK4res{Status: st}
			if b {
				r.Resok4 = &READLINK4resok{Link: []byte("../x")}
			}
			return NfsResop4{Resop: OP_READLINK, Opreadlink: r}
		}, call: func(r *Result, i int) (any, error) { return r.ReadLink(i) },
			want: "../x"},
		{name: "Access", op: OP_ACCESS, mk: func(st Nfsstat4, b bool) NfsResop4 {
			r := &ACCESS4res{Status: st}
			if b {
				r.Resok4 = &ACCESS4resok{Supported: 31, Access: 5}
			}
			return NfsResop4{Resop: OP_ACCESS, Opaccess: r}
		}, call: func(r *Result, i int) (any, error) {
			s, g, err := r.Access(i)
			return [2]uint32{s, g}, err
		}, want: [2]uint32{31, 5}},
	}
}

func TestResultAccessors(t *testing.T) {
	t.Parallel()
	putroot := NfsResop4{Resop: OP_PUTROOTFH, Opputrootfh: &PUTROOTFH4res{}}
	for _, a := range accessors() {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			ok := &Result{Ops: []NfsResop4{putroot, a.mk(NFS4_OK, true)}}
			got, err := a.call(ok, 1)
			if err != nil {
				t.Fatalf("good result: %v", err)
			}
			if !reflect.DeepEqual(got, a.want) {
				t.Errorf("value = %+v, want %+v", got, a.want)
			}

			// The operation's own status becomes an OpError at its index.
			bad := &Result{Status: NFS4ERR_NOENT, Ops: []NfsResop4{putroot, a.mk(NFS4ERR_NOENT, false)}}
			var oe *OpError
			if _, err := a.call(bad, 1); !errors.As(err, &oe) || oe.Index != 1 || oe.Op != a.op || oe.Status != NFS4ERR_NOENT {
				t.Errorf("failed result: err = %v, want OpError{1, %v, NOENT}", err, a.op)
			} else if !strings.Contains(oe.Error(), "operation 1") || !strings.Contains(oe.Error(), oe.OpName()) {
				t.Errorf("OpError text = %q", oe.Error())
			}

			// A result of another operation is refused.
			wrong := &Result{Ops: []NfsResop4{putroot}}
			if _, err := a.call(wrong, 0); err == nil || !strings.Contains(err.Error(), "want") {
				t.Errorf("wrong opcode: err = %v", err)
			}

			// OK status without a body is an error, except for the
			// operations whose reply is a list.
			if !a.noBody {
				nobody := &Result{Ops: []NfsResop4{a.mk(NFS4_OK, false)}}
				if _, err := a.call(nobody, 0); err == nil || !strings.Contains(err.Error(), "without body") {
					t.Errorf("missing body: err = %v", err)
				}
			}

			// Indexes outside the reply.
			for _, i := range []int{-1, 1, 99} {
				if _, err := a.call(wrong, i); err == nil || !strings.Contains(err.Error(), "no result at index") {
					t.Errorf("index %d: err = %v", i, err)
				}
			}
			// When the compound itself failed, that is the error to see.
			if _, err := a.call(&Result{Status: NFS4ERR_DELAY}, 0); !errors.As(err, &oe) || oe.Index != -1 || !oe.Status.Retryable() {
				t.Errorf("empty failed compound: err = %v", err)
			}
		})
	}
}

// statusResop builds a result of op that has only a status.
func statusResop(op NfsOpnum4, st Nfsstat4) NfsResop4 {
	r := NfsResop4{Resop: op}
	switch op {
	case OP_RECLAIM_COMPLETE:
		r.OpreclaimComplete = &RECLAIMCOMPLETE4res{Status: st}
	case OP_DESTROY_SESSION:
		r.OpdestroySession = &DESTROYSESSION4res{Status: st}
	case OP_DESTROY_CLIENTID:
		r.OpdestroyClientid = &DESTROYCLIENTID4res{Status: st}
	case OP_SETCLIENTID_CONFIRM:
		r.OpsetclientidConfirm = &SETCLIENTIDCONFIRM4res{Status: st}
	case OP_RENEW:
		r.Oprenew = &RENEW4res{Status: st}
	case OP_CLOSE:
		r.Opclose = &CLOSE4res{Status: st}
	case OP_BIND_CONN_TO_SESSION:
		r.OpbindConnToSession = &BINDCONNTOSESSION4res{Status: st}
	case OP_PUTFH:
		r.Opputfh = &PUTFH4res{Status: st}
	case OP_PUTROOTFH:
		r.Opputrootfh = &PUTROOTFH4res{Status: st}
	case OP_LOOKUP:
		r.Oplookup = &LOOKUP4res{Status: st}
	case OP_LOOKUPP:
		r.Oplookupp = &LOOKUPP4res{Status: st}
	case OP_SAVEFH:
		r.Opsavefh = &SAVEFH4res{Status: st}
	case OP_RESTOREFH:
		r.Oprestorefh = &RESTOREFH4res{Status: st}
	}
	return r
}

func TestResultStatusOnly(t *testing.T) {
	t.Parallel()
	call := map[string]func(r *Result, op NfsOpnum4) error{
		"StatusOnly":        func(r *Result, op NfsOpnum4) error { return r.StatusOnly(0, op) },
		"StatusOnly2":       func(r *Result, op NfsOpnum4) error { return r.StatusOnly2(0, op) },
		"BindConnToSession": func(r *Result, _ NfsOpnum4) error { return r.BindConnToSession(0) },
		"OpStatus":          func(r *Result, op NfsOpnum4) error { return r.OpStatus(0, op) },
	}
	tests := []struct {
		method string
		ops    []NfsOpnum4
	}{
		{"StatusOnly", []NfsOpnum4{OP_RECLAIM_COMPLETE, OP_DESTROY_SESSION, OP_DESTROY_CLIENTID}},
		{"StatusOnly2", []NfsOpnum4{OP_SETCLIENTID_CONFIRM, OP_RENEW, OP_CLOSE}},
		{"BindConnToSession", []NfsOpnum4{OP_BIND_CONN_TO_SESSION}},
		{"OpStatus", []NfsOpnum4{OP_PUTFH, OP_PUTROOTFH, OP_LOOKUP, OP_LOOKUPP, OP_SAVEFH, OP_RESTOREFH}},
	}
	for _, tt := range tests {
		for _, op := range tt.ops {
			t.Run(tt.method+"/"+op.String(), func(t *testing.T) {
				t.Parallel()
				f := call[tt.method]
				if err := f(&Result{Ops: []NfsResop4{statusResop(op, NFS4_OK)}}, op); err != nil {
					t.Errorf("OK status: %v", err)
				}
				err := f(&Result{Status: NFS4ERR_ACCESS, Ops: []NfsResop4{statusResop(op, NFS4ERR_ACCESS)}}, op)
				var oe *OpError
				if !errors.As(err, &oe) || oe.Index != 0 || oe.Op != op || oe.Status != NFS4ERR_ACCESS {
					t.Errorf("failed status: err = %v", err)
				}
				// The same result asked for as another operation.
				if tt.method == "BindConnToSession" {
					return
				}
				if err := f(&Result{Ops: []NfsResop4{statusResop(op, NFS4_OK)}}, OP_GETFH); err == nil {
					t.Errorf("asking for GETFH of a %v result succeeded", op)
				}
			})
		}
	}
}

func TestStatusOnlyRefusesOtherOperations(t *testing.T) {
	t.Parallel()
	r := &Result{Ops: []NfsResop4{statusResop(OP_PUTFH, NFS4_OK)}}
	if err := r.StatusOnly(0, OP_PUTFH); err == nil || !strings.Contains(err.Error(), "not a status-only") {
		t.Errorf("StatusOnly(PUTFH) = %v", err)
	}
	var oe *OpError
	if err := r.StatusOnly2(0, OP_PUTFH); !errors.As(err, &oe) || oe.Status != NFS4ERR_NOTSUPP {
		t.Errorf("StatusOnly2(PUTFH) = %v, want NOTSUPP", err)
	}
	if err := r.BindConnToSession(0); err == nil || !strings.Contains(err.Error(), "want") {
		t.Errorf("BindConnToSession on a PUTFH result = %v", err)
	}
	g := &Result{Ops: []NfsResop4{{Resop: OP_GETFH, Opgetfh: &GETFH4res{}}}}
	if err := g.OpStatus(0, OP_GETFH); err == nil || !strings.Contains(err.Error(), "has a result body") {
		t.Errorf("OpStatus(GETFH) = %v", err)
	}
}

func TestResultErr(t *testing.T) {
	t.Parallel()
	if err := (&Result{}).Err(); err != nil {
		t.Errorf("OK result: Err = %v", err)
	}
	last := &Result{Status: NFS4ERR_STALE, Ops: []NfsResop4{
		{Resop: OP_PUTFH}, {Resop: OP_LOOKUP},
	}}
	var oe *OpError
	if err := last.Err(); !errors.As(err, &oe) || oe.Index != 1 || oe.Op != OP_LOOKUP || oe.OpName() != "LOOKUP" {
		t.Fatalf("Err = %v, want the last operation", err)
	}
	if !strings.Contains(oe.Error(), "LOOKUP") || !strings.Contains(oe.Error(), "operation 1") {
		t.Errorf("text = %q", oe.Error())
	}
	whole := (&Result{Status: NFS4ERR_MINOR_VERS_MISMATCH}).Err()
	if !errors.As(whole, &oe) || oe.Index != -1 || !strings.Contains(oe.Error(), "compound failed") {
		t.Errorf("compound-level error = %v", whole)
	}
	for st, want := range map[Nfsstat4]bool{NFS4ERR_DELAY: true, NFS4ERR_GRACE: true, NFS4ERR_IO: false, NFS4_OK: false} {
		if st.Retryable() != want {
			t.Errorf("%v.Retryable() = %v", st, !want)
		}
	}
}
