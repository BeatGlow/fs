package nfstest

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

func TestCompoundSemantics(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		t.Run("tag is echoed", func(t *testing.T) {
			var ops []*nfs4.NfsArgop4
			if minor >= 1 {
				e.nextSeq++
				ops = append(ops, e.sequence(0, e.nextSeq, false))
			}
			r := e.callTag(minor, "héllo tag", append(ops, &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH})...)
			if string(r.Tag) != "héllo tag" || r.Status != nfs4.NFS4_OK {
				t.Errorf("tag %q status %v", r.Tag, r.Status)
			}
		})
		t.Run("tag is echoed on failure", func(t *testing.T) {
			r := e.callTag(minor, "t", &nfs4.NfsArgop4{Argop: nfs4.OP_GETFH})
			if string(r.Tag) != "t" {
				t.Errorf("tag %q", r.Tag)
			}
		})
		t.Run("results stop at the failure", func(t *testing.T) {
			r := e.do(opPutRoot(), opLookup("nope"), opGetFH(), opGetFH())
			if len(r.Ops) != 2 || r.Status != nfs4.NFS4ERR_NOENT {
				t.Errorf("%d results, status %v", len(r.Ops), r.Status)
			}
		})
		t.Run("each result carries its opcode", func(t *testing.T) {
			r := e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_TYPE), opGetFH())
			got := []nfs4.NfsOpnum4{r.Ops[0].Resop, r.Ops[1].Resop, r.Ops[2].Resop}
			if !slices.Equal(got, []nfs4.NfsOpnum4{nfs4.OP_PUTROOTFH, nfs4.OP_GETATTR, nfs4.OP_GETFH}) {
				t.Errorf("opcodes %v", got)
			}
		})
		if minor == 0 {
			t.Run("empty compound", func(t *testing.T) {
				r := e.call(0)
				if r.Status != nfs4.NFS4_OK || len(r.Resarray) != 0 {
					t.Errorf("status %v, %d results", r.Status, len(r.Resarray))
				}
			})
		}
	})
}

func TestMinorVersionMismatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		supported []uint32
		minor     uint32
		want      nfs4.Nfsstat4
	}{
		{"default 4.0", nil, 0, nfs4.NFS4_OK},
		{"default 3", nil, 3, nfs4.NFS4ERR_MINOR_VERS_MISMATCH},
		{"default 99", nil, 99, nfs4.NFS4ERR_MINOR_VERS_MISMATCH},
		{"only 4.0, ask 4.1", []uint32{0}, 1, nfs4.NFS4ERR_MINOR_VERS_MISMATCH},
		{"only 4.1, ask 4.0", []uint32{1}, 0, nfs4.NFS4ERR_MINOR_VERS_MISMATCH},
		{"only 4.1, ask 4.2", []uint32{1}, 2, nfs4.NFS4ERR_MINOR_VERS_MISMATCH},
		{"only 4.2, ask 4.2", []uint32{2}, 2, nfs4.NFS4_OK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newBare(t, testFS(), &Options{MinorVersions: tt.supported})
			r := e.callTag(tt.minor, "x", &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH})
			// a 4.1+ compound without SEQUENCE fails differently when supported
			if tt.want == nfs4.NFS4ERR_MINOR_VERS_MISMATCH {
				if r.Status != tt.want || len(r.Resarray) != 0 || string(r.Tag) != "x" {
					t.Errorf("status %v, %d results, tag %q", r.Status, len(r.Resarray), r.Tag)
				}
				return
			}
			if r.Status == nfs4.NFS4ERR_MINOR_VERS_MISMATCH {
				t.Errorf("supported minor version rejected")
			}
		})
	}
}

func TestWriteOpsAreReadOnly(t *testing.T) {
	t.Parallel()
	writes := []*nfs4.NfsArgop4{
		{Argop: nfs4.OP_CREATE, Opcreate: &nfs4.CREATE4args{Objtype: nfs4.Createtype4{Type: nfs4.NF4DIR}, Objname: nfs4.Component4("d")}},
		{Argop: nfs4.OP_LINK, Oplink: &nfs4.LINK4args{Newname: nfs4.Component4("l")}},
		{Argop: nfs4.OP_REMOVE, Opremove: &nfs4.REMOVE4args{Target: nfs4.Component4("hello.txt")}},
		{Argop: nfs4.OP_RENAME, Oprename: &nfs4.RENAME4args{Oldname: nfs4.Component4("a"), Newname: nfs4.Component4("b")}},
		{Argop: nfs4.OP_SETATTR, Opsetattr: &nfs4.SETATTR4args{}},
		{Argop: nfs4.OP_WRITE, Opwrite: &nfs4.WRITE4args{}},
		{Argop: nfs4.OP_COMMIT, Opcommit: &nfs4.COMMIT4args{}},
	}
	writes42 := []*nfs4.NfsArgop4{
		{Argop: nfs4.OP_ALLOCATE, Opallocate: &nfs4.ALLOCATE4args{}},
		{Argop: nfs4.OP_DEALLOCATE, Opdeallocate: &nfs4.DEALLOCATE4args{}},
		{Argop: nfs4.OP_CLONE, Opclone: &nfs4.CLONE4args{}},
		{Argop: nfs4.OP_WRITE_SAME, OpwriteSame: &nfs4.WRITESAME4args{}},
	}
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		ops := writes
		if minor == 2 {
			ops = append(slices.Clone(writes), writes42...)
		}
		for _, op := range ops {
			r := e.do(opPutFH(e.fh("hello.txt")), *op)
			if got := statusOf(r.Ops[1]); got != nfs4.NFS4ERR_ROFS {
				t.Errorf("%v: %v, want ROFS", op.Argop, got)
			}
			r = e.do(*op)
			if got := statusOf(r.Ops[0]); got != nfs4.NFS4ERR_NOFILEHANDLE {
				t.Errorf("%v without filehandle: %v, want NOFILEHANDLE", op.Argop, got)
			}
		}
		if minor < 2 {
			r := e.do(opPutFH(e.fh("hello.txt")), *writes42[0])
			if got := r.Ops[1].Resop; got != nfs4.OP_ILLEGAL {
				t.Errorf("4.2 write operation in 4.%d: %v, want OP_ILLEGAL", minor, got)
			}
		}
	})
}

func TestUnsupportedOps(t *testing.T) {
	t.Parallel()
	notsupp := []*nfs4.NfsArgop4{
		{Argop: nfs4.OP_LOCK, Oplock: &nfs4.LOCK4args{Locker: nfs4.Locker4{NewLockOwner: false, LockOwner: &nfs4.ExistLockOwner4{}}}},
		{Argop: nfs4.OP_LOCKT, Oplockt: &nfs4.LOCKT4args{}},
		{Argop: nfs4.OP_LOCKU, Oplocku: &nfs4.LOCKU4args{}},
		{Argop: nfs4.OP_OPEN_DOWNGRADE, OpopenDowngrade: &nfs4.OPENDOWNGRADE4args{}},
		{Argop: nfs4.OP_VERIFY, Opverify: &nfs4.VERIFY4args{}},
		{Argop: nfs4.OP_NVERIFY, Opnverify: &nfs4.NVERIFY4args{}},
		{Argop: nfs4.OP_DELEGRETURN, Opdelegreturn: &nfs4.DELEGRETURN4args{}},
		{Argop: nfs4.OP_DELEGPURGE, Opdelegpurge: &nfs4.DELEGPURGE4args{}},
		{Argop: nfs4.OP_OPENATTR, Opopenattr: &nfs4.OPENATTR4args{}},
	}
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		for _, op := range notsupp {
			r := e.do(opPutFH(e.fh("hello.txt")), *op)
			if got := statusOf(r.Ops[1]); got != nfs4.NFS4ERR_NOTSUPP {
				t.Errorf("%v: %v, want NOTSUPP", op.Argop, got)
			}
		}
	})
}

func TestIllegalOps(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		put := func(op nfs4.NfsOpnum4) []uint32 { return []uint32{uint32(op)} } //nolint:gosec // opcodes are small
		sequence := func() []uint32 {
			if minor == 0 {
				return nil
			}
			e.nextSeq++
			return append(append([]uint32{uint32(nfs4.OP_SEQUENCE)}, words16(e.sid)...), e.nextSeq, 0, 0, 0)
		}
		tests := []struct {
			name string
			op   uint32
		}{
			{"opcode 0", 0},
			{"opcode 1", 1},
			{"opcode 2", 2},
			{"past the last", 1000},
			{"OP_ILLEGAL itself", uint32(nfs4.OP_ILLEGAL)},
		}
		for _, tt := range tests {
			var ops [][]uint32
			if seq := sequence(); seq != nil {
				ops = append(ops, seq)
			}
			ops = append(ops, put(nfs4.OP_PUTROOTFH), []uint32{tt.op, 7, 7})
			r := e.callRaw(rawCompound("ill", minor, ops...))
			if r.Status != nfs4.NFS4ERR_OP_ILLEGAL {
				t.Errorf("%s: status %v", tt.name, r.Status)
			}
			last := r.Resarray[len(r.Resarray)-1]
			if last.Resop != nfs4.OP_ILLEGAL || last.Opillegal.Status != nfs4.NFS4ERR_OP_ILLEGAL {
				t.Errorf("%s: last result %v", tt.name, last.Resop)
			}
			if minor == 0 && len(r.Resarray) != 2 {
				t.Errorf("%s: %d results, want the PUTROOTFH and the illegal one", tt.name, len(r.Resarray))
			}
			if string(r.Tag) != "ill" {
				t.Errorf("%s: tag %q", tt.name, r.Tag)
			}
		}
	})
}

// words16 packs a session ID into XDR words.
func words16(id nfs4.Sessionid4) []uint32 {
	var out []uint32
	for i := 0; i < 16; i += 4 {
		out = append(out, binary.BigEndian.Uint32(id[i:]))
	}
	return out
}

func TestBadXDRInOperation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 0, testFS(), nil)
	// PUTFH with a 200 byte filehandle: more than NFS4_FHSIZE
	long := []uint32{uint32(nfs4.OP_PUTFH), 200}
	long = append(long, make([]uint32, 50)...)
	r := e.callRaw(rawCompound("", 0, []uint32{uint32(nfs4.OP_PUTROOTFH)}, long))
	if r.Status != nfs4.NFS4ERR_BADXDR || len(r.Resarray) != 2 || r.Resarray[1].Resop != nfs4.OP_PUTFH {
		t.Errorf("status %v, results %d", r.Status, len(r.Resarray))
	}
	if got := r.Resarray[0].Opputrootfh.Status; got != nfs4.NFS4_OK {
		t.Errorf("the operation before the bad one ran: %v", got)
	}
	// a compound that ends inside an operation is garbage at the RPC level
	trunc := rawCompound("", 0, []uint32{uint32(nfs4.OP_LOOKUP), 9, 0x61626364})
	var res nfs4.COMPOUND4res
	err := e.cli.Call(t.Context(), procCompound, trunc, &res)
	if err == nil {
		t.Errorf("truncated compound answered with status %v", res.Status)
	}
}

func TestReadPlusAndSeek(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		fh := e.fh("sparse.bin")
		if minor < 2 {
			for _, op := range []nfs4.NfsArgop4{opReadPlus(anonymous, 0, 10), opSeek(anonymous, 0, nfs4.NFS4_CONTENT_DATA)} {
				if r := e.do(opPutFH(fh), op); r.Ops[1].Resop != nfs4.OP_ILLEGAL {
					t.Errorf("%v in 4.%d: %v", op.Argop, minor, statusOf(r.Ops[1]))
				}
			}
			return
		}
		r := e.do(opPutFH(fh), opReadPlus(anonymous, 0, 5000))
		if r.Status != nfs4.NFS4_OK {
			t.Fatalf("READ_PLUS: %v", r.statuses())
		}
		res := r.Ops[1].OpreadPlus.Resok4
		if !res.Eof || len(res.Contents) != 3 {
			t.Fatalf("eof=%v, %d segments", res.Eof, len(res.Contents))
		}
		c := res.Contents
		if c[0].Content != nfs4.NFS4_CONTENT_DATA || string(c[0].Data.Data) != "head" || c[0].Data.Offset != 0 ||
			c[1].Content != nfs4.NFS4_CONTENT_HOLE || c[1].Hole.Offset != 4 || c[1].Hole.Length != 2048 ||
			c[2].Content != nfs4.NFS4_CONTENT_DATA || string(c[2].Data.Data) != "tail" || c[2].Data.Offset != 2052 {
			t.Errorf("segments %+v %+v %+v", c[0], c[1], c[2])
		}
		// a read that starts inside the hole
		r = e.do(opPutFH(fh), opReadPlus(anonymous, 100, 5000))
		c = r.Ops[1].OpreadPlus.Resok4.Contents
		if len(c) != 2 || c[0].Content != nfs4.NFS4_CONTENT_HOLE || c[0].Hole.Offset != 100 || c[0].Hole.Length != 1952 {
			t.Errorf("segments from inside the hole: %+v", c)
		}
		// a plain file is one data segment; errors are READ's errors
		r = e.do(opPutFH(e.fh("hello.txt")), opReadPlus(anonymous, 0, 100))
		if c := r.Ops[1].OpreadPlus.Resok4.Contents; len(c) != 1 || string(c[0].Data.Data) != "hello world" {
			t.Errorf("small file: %+v", c)
		}
		if r := e.do(opPutFH(e.fh("dir")), opReadPlus(anonymous, 0, 1)); statusOf(r.Ops[1]) != nfs4.NFS4ERR_ISDIR {
			t.Errorf("READ_PLUS of a directory: %v", r.statuses())
		}
		r = e.do(opPutFH(e.fh("empty")), opReadPlus(anonymous, 0, 10))
		if res := r.Ops[1].OpreadPlus.Resok4; !res.Eof || len(res.Contents) != 0 {
			t.Errorf("empty file: %+v", res)
		}

		seek := []struct {
			name    string
			off     uint64
			what    nfs4.DataContent4
			want    uint64
			wantEOF bool
			status  nfs4.Nfsstat4
		}{
			{"data at start", 0, nfs4.NFS4_CONTENT_DATA, 0, false, nfs4.NFS4_OK},
			{"hole from start", 0, nfs4.NFS4_CONTENT_HOLE, 4, false, nfs4.NFS4_OK},
			{"data inside hole", 10, nfs4.NFS4_CONTENT_DATA, 2052, false, nfs4.NFS4_OK},
			{"hole inside hole", 10, nfs4.NFS4_CONTENT_HOLE, 10, false, nfs4.NFS4_OK},
			{"implicit hole at end", 2052, nfs4.NFS4_CONTENT_HOLE, 2056, true, nfs4.NFS4_OK},
			{"offset at end", 2056, nfs4.NFS4_CONTENT_DATA, 0, false, nfs4.NFS4ERR_NXIO},
			{"offset past end", 99999, nfs4.NFS4_CONTENT_HOLE, 0, false, nfs4.NFS4ERR_NXIO},
			{"bad what", 0, 7, 0, false, nfs4.NFS4ERR_UNION_NOTSUPP},
		}
		for _, tt := range seek {
			r := e.do(opPutFH(fh), opSeek(anonymous, tt.off, tt.what))
			got := r.Ops[1].Opseek
			if got.SaStatus != tt.status {
				t.Errorf("%s: status %v, want %v", tt.name, got.SaStatus, tt.status)
				continue
			}
			if tt.status == nfs4.NFS4_OK && (uint64(got.Resok4.Offset) != tt.want || got.Resok4.Eof != tt.wantEOF) {
				t.Errorf("%s: offset %d eof %v, want %d %v", tt.name, got.Resok4.Offset, got.Resok4.Eof, tt.want, tt.wantEOF)
			}
		}
		// a file with no hole: SEEK_HOLE gives the end of file
		r = e.do(opPutFH(e.fh("hello.txt")), opSeek(anonymous, 3, nfs4.NFS4_CONTENT_HOLE))
		if got := r.Ops[1].Opseek.Resok4; uint64(got.Offset) != 11 || !got.Eof {
			t.Errorf("SEEK_HOLE in a dense file: %+v", got)
		}
	})
}
