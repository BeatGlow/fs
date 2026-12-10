package nfstest

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

func TestAccess(t *testing.T) {
	t.Parallel()
	const all = nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_MODIFY | nfs4.ACCESS4_EXTEND | nfs4.ACCESS4_DELETE | nfs4.ACCESS4_EXECUTE
	tests := []struct {
		name          string
		path          []string
		ask           uint32
		wantSupported uint32
		wantAccess    uint32
		wantStatus    nfs4.Nfsstat4
	}{
		{"file", []string{"hello.txt"}, all, nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_EXECUTE, nfs4.ACCESS4_READ, nfs4.NFS4_OK},
		{"executable", []string{"exec.sh"}, all, nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_EXECUTE, nfs4.ACCESS4_READ | nfs4.ACCESS4_EXECUTE, nfs4.NFS4_OK},
		{"directory", []string{"dir"}, all, nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_EXECUTE, nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP, nfs4.NFS4_OK},
		{"write only file", []string{"secret"}, all, nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_EXECUTE, 0, nfs4.NFS4_OK},
		{"read only asked", []string{"hello.txt"}, nfs4.ACCESS4_READ, nfs4.ACCESS4_READ, nfs4.ACCESS4_READ, nfs4.NFS4_OK},
		{"write bits unsupported", []string{"hello.txt"}, nfs4.ACCESS4_MODIFY | nfs4.ACCESS4_EXTEND, 0, 0, nfs4.NFS4_OK},
		{"unknown bit", []string{"hello.txt"}, 0x80, 0, 0, nfs4.NFS4ERR_INVAL},
	}
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				ops := []nfs4.NfsArgop4{opPutRoot(), opLookup("export")}
				for _, n := range tt.path {
					ops = append(ops, opLookup(n))
				}
				r := e.do(append(ops, opAccess(tt.ask))...)
				last := r.Ops[len(r.Ops)-1]
				if st := statusOf(last); st != tt.wantStatus {
					t.Fatalf("status = %v, want %v", st, tt.wantStatus)
				}
				if tt.wantStatus != nfs4.NFS4_OK {
					return
				}
				ok := last.Opaccess.Resok4
				if ok.Supported != tt.wantSupported || ok.Access != tt.wantAccess {
					t.Errorf("supported %#x access %#x, want %#x and %#x", ok.Supported, ok.Access, tt.wantSupported, tt.wantAccess)
				}
			})
		}
		if r := e.do(opAccess(1)); r.Status != nfs4.NFS4ERR_NOFILEHANDLE {
			t.Errorf("ACCESS without filehandle: %v", r.statuses())
		}
	})
}

// readAll reads a whole file with consecutive READs and returns the data
// and how many calls it took.
func readAll(t *testing.T, e *env, sid nfs4.Stateid4, fh []byte, chunk uint32) ([]byte, int) {
	t.Helper()
	var data []byte
	for calls := 1; ; calls++ {
		r := e.do(opPutFH(fh), opRead(sid, uint64(len(data)), chunk))
		if r.Status != nfs4.NFS4_OK {
			t.Fatalf("READ at %d: %v", len(data), r.statuses())
		}
		ok := r.Ops[1].Opread.Resok4
		data = append(data, ok.Data...)
		if ok.Eof {
			return data, calls
		}
		if len(ok.Data) == 0 {
			t.Fatalf("READ at %d returned no data and no EOF", len(data))
		}
		if calls > 1000 {
			t.Fatal("too many READs")
		}
	}
}

func TestReadAnonymous(t *testing.T) {
	t.Parallel()
	fsys := testFS()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, fsys, &Options{MaxRead: 8192})
		hello := e.fh("hello.txt")
		tests := []struct {
			name    string
			fh      []byte
			off     uint64
			count   uint32
			want    []byte
			wantEOF bool
		}{
			{"whole file", hello, 0, 100, []byte("hello world"), true},
			{"middle", hello, 6, 3, []byte("wor"), false},
			{"ends exactly at eof", hello, 6, 5, []byte("world"), true},
			{"offset at eof", hello, 11, 10, nil, true},
			{"offset past eof", hello, 5000, 10, nil, true},
			{"zero count", hello, 0, 0, nil, false},
			{"empty file", e.fh("empty"), 0, 10, nil, true},
			{"count above max read", e.fh("big.bin"), 0, 100000, fsys["big.bin"].Data[:8192], false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				r := e.do(opPutFH(tt.fh), opRead(anonymous, tt.off, tt.count))
				if r.Status != nfs4.NFS4_OK {
					t.Fatalf("statuses %v", r.statuses())
				}
				ok := r.Ops[1].Opread.Resok4
				if !bytes.Equal(ok.Data, tt.want) || ok.Eof != tt.wantEOF {
					t.Errorf("got %d bytes eof=%v, want %d bytes eof=%v", len(ok.Data), ok.Eof, len(tt.want), tt.wantEOF)
				}
			})
		}
		t.Run("bypass stateid", func(t *testing.T) {
			bypass := nfs4.Stateid4{Seqid: 0xffffffff, Other: [12]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
			if r := e.do(opPutFH(hello), opRead(bypass, 0, 5)); r.Status != nfs4.NFS4_OK {
				t.Errorf("statuses %v", r.statuses())
			}
		})
		t.Run("multi read of a large file", func(t *testing.T) {
			data, calls := readAll(t, e, anonymous, e.fh("big.bin"), 1<<20)
			if !bytes.Equal(data, fsys["big.bin"].Data) {
				t.Error("content differs")
			}
			if want := (len(data) + 8191) / 8192; calls != want {
				t.Errorf("%d READs, want %d", calls, want)
			}
		})
	})
}

func TestReadErrors(t *testing.T) {
	t.Parallel()
	for _, minor := range allMinors {
		t.Run(fmt.Sprint(minor), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, minor, testFS(), nil)
			unknown := nfs4.Stateid4{Seqid: 1, Other: [12]byte{1}}
			tests := []struct {
				name string
				ops  []nfs4.NfsArgop4
				want nfs4.Nfsstat4
			}{
				{"no filehandle", []nfs4.NfsArgop4{opRead(anonymous, 0, 1)}, nfs4.NFS4ERR_NOFILEHANDLE},
				{"directory", []nfs4.NfsArgop4{opPutFH(e.fh("dir")), opRead(anonymous, 0, 1)}, nfs4.NFS4ERR_ISDIR},
				{"pseudo directory", []nfs4.NfsArgop4{opPutRoot(), opRead(anonymous, 0, 1)}, nfs4.NFS4ERR_ISDIR},
				{"symlink", []nfs4.NfsArgop4{opPutFH(e.fh("link")), opRead(anonymous, 0, 1)}, nfs4.NFS4ERR_SYMLINK},
				{"no read permission", []nfs4.NfsArgop4{opPutFH(e.fh("secret")), opRead(anonymous, 0, 1)}, nfs4.NFS4ERR_ACCESS},
				{"unknown stateid", []nfs4.NfsArgop4{opPutFH(e.fh("hello.txt")), opRead(unknown, 0, 1)}, nfs4.NFS4ERR_STALE_STATEID},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					r := e.do(tt.ops...)
					if st := statusOf(r.Ops[len(r.Ops)-1]); st != tt.want {
						t.Errorf("status = %v, want %v", st, tt.want)
					}
				})
			}
		})
	}
}

func TestReadWithOpenStateid(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), &Options{MaxRead: 4096})
		fh := e.fh("big.bin")
		sid := e.openRead(fh, "o1")
		data, _ := readAll(t, e, sid, fh, 1<<20)
		if len(data) != 200_000 {
			t.Errorf("read %d bytes", len(data))
		}
		// a stateid for another file is refused
		other := e.fh("hello.txt")
		if r := e.do(opPutFH(other), opRead(sid, 0, 1)); statusOf(r.Ops[1]) != nfs4.NFS4ERR_BAD_STATEID {
			t.Errorf("READ with another file's stateid: %v", r.statuses())
		}
		// seqid zero always means the current stateid
		zero := sid
		zero.Seqid = 0
		if r := e.do(opPutFH(fh), opRead(zero, 0, 1)); r.Status != nfs4.NFS4_OK {
			t.Errorf("seqid 0: %v", r.statuses())
		}
		// a seqid from the future is never valid
		future := sid
		future.Seqid += 5
		if r := e.do(opPutFH(fh), opRead(future, 0, 1)); statusOf(r.Ops[1]) != nfs4.NFS4ERR_BAD_STATEID {
			t.Errorf("future seqid: %v", r.statuses())
		}
		// an old seqid is OLD_STATEID in 4.0 and accepted afterwards
		old := sid
		old.Seqid--
		r := e.do(opPutFH(fh), opRead(old, 0, 1))
		if minor == 0 {
			if statusOf(r.Ops[1]) != nfs4.NFS4ERR_OLD_STATEID {
				t.Errorf("old seqid in 4.0: %v", r.statuses())
			}
		} else if old.Seqid != 0 && r.Status != nfs4.NFS4_OK {
			t.Errorf("old seqid in 4.%d: %v", minor, r.statuses())
		}
	})
}

// openRead opens fh for reading and returns the usable stateid, doing the
// 4.0 confirmation when needed. Opening twice with the same owner gives the
// same stateid with a higher seqid.
func (e *env) openRead(fh []byte, owner string) nfs4.Stateid4 {
	e.t.Helper()
	sid, _ := e.openReadFlags(fh, owner)
	return sid
}

func (e *env) openArgs(owner string, access, deny uint32, claim nfs4.OpenClaim4) nfs4.NfsArgop4 {
	e.ownerSeq[owner]++
	return nfs4.NfsArgop4{Argop: nfs4.OP_OPEN, Opopen: &nfs4.OPEN4args{
		Seqid:       nfs4.Seqid4(e.ownerSeq[owner]),
		ShareAccess: access,
		ShareDeny:   deny,
		Owner:       nfs4.OpenOwner4{Clientid: nfs4.Clientid4(e.clientid), Owner: []byte(owner)},
		Openhow:     nfs4.Openflag4{Opentype: nfs4.OPEN4_NOCREATE},
		Claim:       claim,
	}}
}

func (e *env) openReadFlags(fh []byte, owner string) (nfs4.Stateid4, uint32) {
	e.t.Helper()
	claim := nfs4.OpenClaim4{Claim: nfs4.CLAIM_FH}
	if e.minor == 0 {
		claim = nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4(fhName(e, fh))}
	}
	ops := []nfs4.NfsArgop4{opPutFH(fh)}
	if e.minor == 0 {
		ops = []nfs4.NfsArgop4{opPutFH(e.parentFH(fh))}
	}
	ops = append(ops, e.openArgs(owner, nfs4.OPEN4_SHARE_ACCESS_READ, nfs4.OPEN4_SHARE_DENY_NONE, claim))
	r := e.do(ops...)
	if r.Status != nfs4.NFS4_OK {
		e.t.Fatalf("OPEN: %v", r.statuses())
	}
	ok := r.Ops[1].Opopen.Resok4
	sid := ok.Stateid
	if ok.Rflags&nfs4.OPEN4_RESULT_CONFIRM != 0 {
		e.ownerSeq[owner]++
		c := e.do(opPutFH(fh), nfs4.NfsArgop4{Argop: nfs4.OP_OPEN_CONFIRM, OpopenConfirm: &nfs4.OPENCONFIRM4args{
			OpenStateid: sid, Seqid: nfs4.Seqid4(e.ownerSeq[owner]),
		}})
		if c.Status != nfs4.NFS4_OK {
			e.t.Fatalf("OPEN_CONFIRM: %v", c.statuses())
		}
		sid = c.Ops[1].OpopenConfirm.Resok4.Stateid
	}
	return sid, ok.Rflags
}

// names remembered by fh() so openReadFlags can find the parent in 4.0,
// which needs CLAIM_NULL.
func fhName(e *env, fh []byte) string { return e.names[string(fh)] }

func (e *env) parentFH(fh []byte) []byte { return e.parents[string(fh)] }
