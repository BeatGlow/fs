package nfs4_test

import (
	"context"
	"errors"
	"testing"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/v4/fakeserver"
)

func client(t *testing.T, s *fakeserver.Server) *sunrpc.Client {
	t.Helper()
	c := sunrpc.NewClient(s.Conn(), sunrpc.Config{Prog: nfs4.NFS4_PROGRAM, Vers: nfs4.NFS_V4})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func okResop(op nfs4.NfsOpnum4) nfs4.NfsResop4 {
	r := nfs4.NfsResop4{Resop: op}
	switch op {
	case nfs4.OP_PUTROOTFH:
		r.Opputrootfh = &nfs4.PUTROOTFH4res{}
	case nfs4.OP_PUTFH:
		r.Opputfh = &nfs4.PUTFH4res{}
	case nfs4.OP_LOOKUP:
		r.Oplookup = &nfs4.LOOKUP4res{}
	case nfs4.OP_LOOKUPP:
		r.Oplookupp = &nfs4.LOOKUPP4res{}
	case nfs4.OP_SAVEFH:
		r.Opsavefh = &nfs4.SAVEFH4res{}
	case nfs4.OP_RESTOREFH:
		r.Oprestorefh = &nfs4.RESTOREFH4res{}
	case nfs4.OP_GETFH:
		r.Opgetfh = &nfs4.GETFH4res{Resok4: &nfs4.GETFH4resok{Object: []byte{9, 8}}}
	case nfs4.OP_GETATTR:
		a, _ := nfs4.EncodeAttrs(&nfs4.Attrs{Mask: nfs4.MustRequest(nfs4.FATTR4_SIZE), Size: 42})
		r.Opgetattr = &nfs4.GETATTR4res{Resok4: &nfs4.GETATTR4resok{Attributes: a}}
	case nfs4.OP_READ:
		r.Opread = &nfs4.READ4res{Resok4: &nfs4.READ4resok{Eof: true, Data: []byte("data")}}
	case nfs4.OP_READDIR:
		r.Opreaddir = &nfs4.READDIR4res{Resok4: &nfs4.READDIR4resok{Reply: nfs4.Dirlist4{Eof: true}}}
	case nfs4.OP_READLINK:
		r.Opreadlink = &nfs4.READLINK4res{Resok4: &nfs4.READLINK4resok{Link: []byte("target")}}
	case nfs4.OP_ACCESS:
		r.Opaccess = &nfs4.ACCESS4res{Resok4: &nfs4.ACCESS4resok{Supported: 3, Access: 1}}
	case nfs4.OP_SECINFO:
		r.Opsecinfo = &nfs4.SECINFO4res{}
	}
	return r
}

// echo answers every operation successfully.
func echo(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
	res := &nfs4.COMPOUND4res{Tag: args.Tag}
	for _, a := range args.Argarray {
		res.Resarray = append(res.Resarray, okResop(a.Argop))
	}
	return res
}

func TestCallAllOperations(t *testing.T) {
	t.Parallel()
	var got *nfs4.COMPOUND4args
	c := client(t, &fakeserver.Server{Compound: func(a *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
		got = a
		return echo(a)
	}})
	var cp nfs4.Compound
	cp.Tag = "tag"
	cp.Minor = 0
	cp.PutRootFH().PutFH([]byte{1}).Lookup("a").LookupP().GetAttr(nfs4.MustRequest(nfs4.FATTR4_SIZE)).GetFH().
		Read(nfs4.Stateid4{}, 5, 10).ReadDir(7, [8]byte{1}, 100, 200, nfs4.MustRequest(nfs4.FATTR4_TYPE)).ReadLink().
		Access(1).SaveFH().RestoreFH().SecInfo("b")
	if cp.Len() != 13 {
		t.Fatalf("Len = %d, want 13", cp.Len())
	}
	res, err := nfs4.Call(context.Background(), c, &cp)
	if err != nil {
		t.Fatal(err)
	}
	if res.Err() != nil || res.Tag != "tag" || len(res.Ops) != 13 {
		t.Fatalf("result = %+v, err %v", res, res.Err())
	}
	if string(got.Tag) != "tag" || got.Minorversion != 0 || len(got.Argarray) != 13 {
		t.Errorf("server saw %+v", got)
	}
	if rd := got.Argarray[7].Opreaddir; rd.Cookie != 7 || rd.Dircount != 100 || rd.Maxcount != 200 || rd.Cookieverf[0] != 1 {
		t.Errorf("readdir args = %+v", rd)
	}
	if rd := got.Argarray[6].Opread; rd.Offset != 5 || rd.Count != 10 {
		t.Errorf("read args = %+v", rd)
	}

	for i, op := range []nfs4.NfsOpnum4{nfs4.OP_PUTROOTFH, nfs4.OP_PUTFH, nfs4.OP_LOOKUP, nfs4.OP_LOOKUPP} {
		if err := res.OpStatus(i, op); err != nil {
			t.Errorf("OpStatus(%d): %v", i, err)
		}
	}
	if f, err := res.GetAttr(4); err != nil || f.Attrmask == nil {
		t.Errorf("GetAttr: %v %v", f, err)
	}
	if fh, err := res.GetFH(5); err != nil || string(fh) != "\x09\x08" {
		t.Errorf("GetFH = %v, %v", fh, err)
	}
	if d, eof, err := res.Read(6); err != nil || !eof || string(d) != "data" {
		t.Errorf("Read = %q %v %v", d, eof, err)
	}
	if rd, err := res.ReadDir(7); err != nil || !rd.Reply.Eof {
		t.Errorf("ReadDir = %v %v", rd, err)
	}
	if l, err := res.ReadLink(8); err != nil || l != "target" {
		t.Errorf("ReadLink = %q %v", l, err)
	}
	if s, g, err := res.Access(9); err != nil || s != 3 || g != 1 {
		t.Errorf("Access = %d %d %v", s, g, err)
	}
	for i, op := range []nfs4.NfsOpnum4{nfs4.OP_SAVEFH, nfs4.OP_RESTOREFH} {
		if err := res.OpStatus(10+i, op); err != nil {
			t.Errorf("OpStatus: %v", err)
		}
	}
}

func TestAccessorErrors(t *testing.T) {
	t.Parallel()
	c := client(t, &fakeserver.Server{Compound: func(_ *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
		return &nfs4.COMPOUND4res{
			Status: nfs4.NFS4ERR_NOENT,
			Resarray: []nfs4.NfsResop4{
				okResop(nfs4.OP_PUTFH),
				{Resop: nfs4.OP_LOOKUP, Oplookup: &nfs4.LOOKUP4res{Status: nfs4.NFS4ERR_NOENT}},
			},
		}
	}})
	res, err := nfs4.Call(context.Background(), c, new(nfs4.Compound).PutFH([]byte{1}).Lookup("x").GetFH())
	if err != nil {
		t.Fatal(err)
	}
	var oe *nfs4.OpError
	if !errors.As(res.Err(), &oe) || oe.Index != 1 || oe.Op != nfs4.OP_LOOKUP || oe.Status != nfs4.NFS4ERR_NOENT || oe.OpName() != "LOOKUP" {
		t.Fatalf("Err = %v", res.Err())
	}
	if oe.Error() == "" {
		t.Error("empty message")
	}
	if err := res.OpStatus(1, nfs4.OP_LOOKUP); !errors.As(err, &oe) || oe.Index != 1 {
		t.Errorf("OpStatus error = %v", err)
	}
	if _, err := res.GetFH(2); !errors.As(err, &oe) {
		t.Errorf("GetFH beyond failure = %v, want the compound's failure", err)
	}
	if _, err := res.GetFH(0); err == nil {
		t.Error("GetFH on a PUTFH result succeeded")
	}
	if err := res.OpStatus(0, nfs4.OP_GETATTR); err == nil {
		t.Error("OpStatus with wrong opcode succeeded")
	}
	if err := res.OpStatus(0, nfs4.OP_READ); err == nil {
		t.Error("OpStatus of op with body succeeded")
	}
	if !nfs4.NFS4ERR_DELAY.Retryable() || !nfs4.NFS4ERR_GRACE.Retryable() || nfs4.NFS4ERR_NOENT.Retryable() {
		t.Error("Retryable wrong")
	}
}

func TestResultAccessorFailures(t *testing.T) {
	t.Parallel()
	failed := func(op nfs4.NfsOpnum4) nfs4.NfsResop4 {
		switch op {
		case nfs4.OP_GETATTR:
			return nfs4.NfsResop4{Resop: op, Opgetattr: &nfs4.GETATTR4res{Status: nfs4.NFS4ERR_IO}}
		case nfs4.OP_GETFH:
			return nfs4.NfsResop4{Resop: op, Opgetfh: &nfs4.GETFH4res{Status: nfs4.NFS4ERR_IO}}
		case nfs4.OP_READ:
			return nfs4.NfsResop4{Resop: op, Opread: &nfs4.READ4res{Status: nfs4.NFS4ERR_IO}}
		case nfs4.OP_READDIR:
			return nfs4.NfsResop4{Resop: op, Opreaddir: &nfs4.READDIR4res{Status: nfs4.NFS4ERR_IO}}
		case nfs4.OP_READLINK:
			return nfs4.NfsResop4{Resop: op, Opreadlink: &nfs4.READLINK4res{Status: nfs4.NFS4ERR_IO}}
		default:
			return nfs4.NfsResop4{Resop: op, Opaccess: &nfs4.ACCESS4res{Status: nfs4.NFS4ERR_IO}}
		}
	}
	ops := []nfs4.NfsOpnum4{nfs4.OP_GETATTR, nfs4.OP_GETFH, nfs4.OP_READ, nfs4.OP_READDIR, nfs4.OP_READLINK, nfs4.OP_ACCESS}
	for _, op := range ops {
		t.Run(op.String(), func(t *testing.T) {
			t.Parallel()
			r := &nfs4.Result{Status: nfs4.NFS4ERR_IO, Ops: []nfs4.NfsResop4{failed(op)}}
			var err error
			switch op {
			case nfs4.OP_GETATTR:
				_, err = r.GetAttr(0)
			case nfs4.OP_GETFH:
				_, err = r.GetFH(0)
			case nfs4.OP_READ:
				_, _, err = r.Read(0)
			case nfs4.OP_READDIR:
				_, err = r.ReadDir(0)
			case nfs4.OP_READLINK:
				_, err = r.ReadLink(0)
			case nfs4.OP_ACCESS:
				_, _, err = r.Access(0)
			}
			var oe *nfs4.OpError
			if !errors.As(err, &oe) || oe.Status != nfs4.NFS4ERR_IO {
				t.Errorf("error = %v, want OpError IO", err)
			}
		})
	}
	empty := &nfs4.Result{}
	if _, err := empty.GetFH(0); err == nil {
		t.Error("GetFH on empty result succeeded")
	}
	var oe *nfs4.OpError
	bad := &nfs4.Result{Status: nfs4.NFS4ERR_MINOR_VERS_MISMATCH}
	if !errors.As(bad.Err(), &oe) || oe.Index != -1 || oe.Error() == "" {
		t.Errorf("compound-level Err = %v", bad.Err())
	}
}

func TestBuilderRejectsBadNames(t *testing.T) {
	t.Parallel()
	c := client(t, &fakeserver.Server{Compound: echo})
	for _, name := range []string{"", ".", "..", "a/b", "a\x00b"} {
		for _, build := range []func(string) *nfs4.Compound{
			func(n string) *nfs4.Compound { return new(nfs4.Compound).Lookup(n) },
			func(n string) *nfs4.Compound { return new(nfs4.Compound).SecInfo(n) },
		} {
			_, err := nfs4.Call(context.Background(), c, build(name).Lookup("fine"))
			if !errors.Is(err, nfs4.ErrBadName) {
				t.Errorf("name %q: error = %v, want ErrBadName", name, err)
			}
		}
	}
}

func TestCallRejectsMismatchedReplies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		res  *nfs4.COMPOUND4res
	}{
		{"wrong opcode", &nfs4.COMPOUND4res{Resarray: []nfs4.NfsResop4{okResop(nfs4.OP_PUTROOTFH)}}},
		{"too many results", &nfs4.COMPOUND4res{Resarray: []nfs4.NfsResop4{okResop(nfs4.OP_PUTFH), okResop(nfs4.OP_GETFH)}}},
		{"OK but short", &nfs4.COMPOUND4res{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := client(t, &fakeserver.Server{Compound: func(*nfs4.COMPOUND4args) *nfs4.COMPOUND4res { return tt.res }})
			_, err := nfs4.Call(context.Background(), c, new(nfs4.Compound).PutFH([]byte{1}))
			if !errors.Is(err, nfs4.ErrBadReply) {
				t.Errorf("error = %v, want ErrBadReply", err)
			}
		})
	}
}

func TestCallTransportError(t *testing.T) {
	t.Parallel()
	c := client(t, &fakeserver.Server{Accept: fakeserver.AcceptProgMismatch})
	_, err := nfs4.Call(context.Background(), c, new(nfs4.Compound).PutRootFH())
	var ae *sunrpc.AcceptError
	if !errors.As(err, &ae) || ae.Stat != sunrpc.ProgMismatch {
		t.Errorf("error = %v, want AcceptError PROG_MISMATCH", err)
	}
}

func TestCompoundHasOp(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		build func() *nfs4.Compound
		ask   []nfs4.NfsOpnum4
		want  bool
	}{
		{"empty compound", func() *nfs4.Compound { return new(nfs4.Compound) }, []nfs4.NfsOpnum4{nfs4.OP_READ}, false},
		{"present", func() *nfs4.Compound { return new(nfs4.Compound).PutFH([]byte{1}).Read(nfs4.Stateid4{}, 0, 1) }, []nfs4.NfsOpnum4{nfs4.OP_READ}, true},
		{"one of several", func() *nfs4.Compound { return new(nfs4.Compound).PutFH([]byte{1}).GetFH() }, []nfs4.NfsOpnum4{nfs4.OP_READ, nfs4.OP_GETFH}, true},
		{"absent", func() *nfs4.Compound { return new(nfs4.Compound).PutFH([]byte{1}).GetFH() }, []nfs4.NfsOpnum4{nfs4.OP_READ, nfs4.OP_READDIR}, false},
		{"no operations asked", func() *nfs4.Compound { return new(nfs4.Compound).GetFH() }, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.build().HasOp(tt.ask...); got != tt.want {
				t.Errorf("HasOp(%v) = %v, want %v", tt.ask, got, tt.want)
			}
		})
	}
}

func TestCompoundGrowKeepsOperations(t *testing.T) {
	t.Parallel()
	c := new(nfs4.Compound).Grow(8).PutRootFH().Lookup("a").GetFH()
	if c.Len() != 3 {
		t.Fatalf("Len = %d after Grow and 3 operations, want 3", c.Len())
	}
	ops := c.Ops()
	want := []nfs4.NfsOpnum4{nfs4.OP_PUTROOTFH, nfs4.OP_LOOKUP, nfs4.OP_GETFH}
	for i, op := range ops {
		if op.Argop != want[i] {
			t.Errorf("operation %d = %v, want %v", i, op.Argop, want[i])
		}
	}
	if g := new(nfs4.Compound).Grow(0); g.Len() != 0 {
		t.Errorf("Len after Grow(0) = %d, want 0", g.Len())
	}
}
