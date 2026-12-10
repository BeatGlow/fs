package nfstest

import (
	"fmt"
	"slices"
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

var allMinors = []uint32{0, 1, 2}

func forMinors(t *testing.T, fn func(t *testing.T, minor uint32)) {
	t.Helper()
	for _, m := range allMinors {
		t.Run(fmt.Sprintf("v4.%d", m), func(t *testing.T) {
			t.Parallel()
			fn(t, m)
		})
	}
}

func TestNavigationStatuses(t *testing.T) {
	t.Parallel()
	const (
		ok       = nfs4.NFS4_OK
		nofh     = nfs4.NFS4ERR_NOFILEHANDLE
		notdir   = nfs4.NFS4ERR_NOTDIR
		noent    = nfs4.NFS4ERR_NOENT
		inval    = nfs4.NFS4ERR_INVAL
		symlink  = nfs4.NFS4ERR_SYMLINK
		badname  = nfs4.NFS4ERR_BADNAME
		restorfh = nfs4.NFS4ERR_RESTOREFH
	)
	tests := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want []nfs4.Nfsstat4
	}{
		{"putrootfh getfh", []nfs4.NfsArgop4{opPutRoot(), opGetFH()}, []nfs4.Nfsstat4{ok, ok}},
		{"putpubfh getfh", []nfs4.NfsArgop4{opPutPub(), opGetFH()}, []nfs4.Nfsstat4{ok, ok}},
		{"getfh without filehandle", []nfs4.NfsArgop4{opGetFH()}, []nfs4.Nfsstat4{nofh}},
		{"lookup without filehandle", []nfs4.NfsArgop4{opLookup("export")}, []nfs4.Nfsstat4{nofh}},
		{"lookupp without filehandle", []nfs4.NfsArgop4{opLookupP()}, []nfs4.Nfsstat4{nofh}},
		{"getattr without filehandle", []nfs4.NfsArgop4{opGetAttr(nfs4.FATTR4_TYPE)}, []nfs4.Nfsstat4{nofh}},
		{"savefh without filehandle", []nfs4.NfsArgop4{opSaveFH()}, []nfs4.Nfsstat4{nofh}},
		{"restorefh without saved", []nfs4.NfsArgop4{opPutRoot(), opRestoreFH()}, []nfs4.Nfsstat4{ok, restorfh}},
		{"lookup export", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("hello.txt"), opGetFH()}, []nfs4.Nfsstat4{ok, ok, ok, ok}},
		{"lookup missing in pseudo", []nfs4.NfsArgop4{opPutRoot(), opLookup("nope")}, []nfs4.Nfsstat4{ok, noent}},
		{"lookup missing", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("nope")}, []nfs4.Nfsstat4{ok, ok, noent}},
		{"stop at first failure", []nfs4.NfsArgop4{opPutRoot(), opLookup("nope"), opGetFH()}, []nfs4.Nfsstat4{ok, noent}},
		{"empty name", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("")}, []nfs4.Nfsstat4{ok, ok, inval}},
		{"slash in name", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("dir/a.txt")}, []nfs4.Nfsstat4{ok, ok, badname}},
		{"nul in name", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("a\x00b")}, []nfs4.Nfsstat4{ok, ok, badname}},
		{"invalid utf-8", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("\xff\xfe")}, []nfs4.Nfsstat4{ok, ok, inval}},
		{"name too long", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup(repeat('x', 256))}, []nfs4.Nfsstat4{ok, ok, nfs4.NFS4ERR_NAMETOOLONG}},
		{"dot has no meaning", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup(".")}, []nfs4.Nfsstat4{ok, ok, noent}},
		{"dotdot has no meaning", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("..")}, []nfs4.Nfsstat4{ok, ok, noent}},
		{"lookup in file", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("hello.txt"), opLookup("x")}, []nfs4.Nfsstat4{ok, ok, ok, notdir}},
		{"lookup through symlink", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("dirlink"), opLookup("a.txt")}, []nfs4.Nfsstat4{ok, ok, ok, symlink}},
		{"lookupp in tree", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("dir"), opLookup("sub"), opLookupP(), opLookupP(), opGetFH()}, []nfs4.Nfsstat4{ok, ok, ok, ok, ok, ok, ok}},
		{"lookupp to pseudo root", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookupP(), opGetFH()}, []nfs4.Nfsstat4{ok, ok, ok, ok}},
		{"lookupp above pseudo root", []nfs4.NfsArgop4{opPutRoot(), opLookupP()}, []nfs4.Nfsstat4{ok, noent}},
		{"lookupp from file", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opLookup("hello.txt"), opLookupP()}, []nfs4.Nfsstat4{ok, ok, ok, notdir}},
		{"savefh restorefh", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opSaveFH(), opLookup("dir"), opRestoreFH(), opGetFH()}, []nfs4.Nfsstat4{ok, ok, ok, ok, ok, ok}},
		{"putfh garbage length", []nfs4.NfsArgop4{opPutFH([]byte{1, 2, 3})}, []nfs4.Nfsstat4{nfs4.NFS4ERR_BADHANDLE}},
		{"putfh bad magic", []nfs4.NfsArgop4{opPutFH(make([]byte, fhSize))}, []nfs4.Nfsstat4{nfs4.NFS4ERR_BADHANDLE}},
	}
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				r := e.do(tt.ops...)
				if got := r.statuses(); !slices.Equal(got, tt.want) {
					t.Errorf("statuses = %v, want %v", got, tt.want)
				}
				wantTop := tt.want[len(tt.want)-1]
				if r.Status != wantTop {
					t.Errorf("compound status = %v, want %v", r.Status, wantTop)
				}
			})
		}
	})
}

func repeat(c byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

func TestFilehandlesAreStableAndStale(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		fsys := testFS()
		e := newEnv(t, minor, fsys, nil)
		a := e.fh("dir", "a.txt")
		if b := e.fh("dir", "a.txt"); !sameBytes(a, b) {
			t.Errorf("handle changed between lookups: %x vs %x", a, b)
		}
		if c := e.fh("dir", "b.txt"); sameBytes(a, c) {
			t.Error("two files share a handle")
		}
		// the same handle works from a fresh compound
		r := e.do(opPutFH(a), opGetAttr(nfs4.FATTR4_SIZE))
		if r.Status != nfs4.NFS4_OK {
			t.Fatalf("PUTFH of issued handle: %v", r.statuses())
		}
		// a handle that was never issued
		unknown := slices.Clone(a)
		unknown[len(unknown)-1] ^= 0x7f
		unknown[len(unknown)-2] ^= 0x7f
		if r := e.do(opPutFH(unknown)); r.Status != nfs4.NFS4ERR_STALE {
			t.Errorf("unknown handle: %v, want STALE", r.statuses())
		}
		// a handle from another server instance
		other := slices.Clone(a)
		other[4] ^= 0xff
		if r := e.do(opPutFH(other)); r.Status != nfs4.NFS4ERR_STALE {
			t.Errorf("foreign boot handle: %v, want STALE", r.statuses())
		}
		// removing the file makes its handle stale
		e.srv.Update(func() { delete(fsys, "dir/a.txt") })
		if r := e.do(opPutFH(a)); r.Status != nfs4.NFS4ERR_STALE {
			t.Errorf("removed file: %v, want STALE", r.statuses())
		}
		// an operation on a stale current filehandle is stale too
		b := e.fh("dir", "b.txt")
		e.srv.Update(func() { delete(fsys, "dir/b.txt") })
		if r := e.do(opPutFH(b), opGetAttr(nfs4.FATTR4_SIZE)); r.Status != nfs4.NFS4ERR_STALE {
			t.Errorf("stale getattr: %v", r.statuses())
		}
	})
}

func TestExportPaths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		export string
		walk   []string // from PUTROOTFH to the file hello.txt
	}{
		{"default", "", []string{"export", "hello.txt"}},
		{"nested", "/srv/nfs/data", []string{"srv", "nfs", "data", "hello.txt"}},
		{"unclean", "//a//b/", []string{"a", "b", "hello.txt"}},
		{"root", "/", []string{"hello.txt"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, 0, testFS(), &Options{Export: tt.export})
			ops := []nfs4.NfsArgop4{opPutRoot()}
			for _, n := range tt.walk {
				ops = append(ops, opLookup(n))
			}
			ops = append(ops, opGetAttr(nfs4.FATTR4_SIZE, nfs4.FATTR4_FSID))
			if r := e.do(ops...); r.Status != nfs4.NFS4_OK {
				t.Fatalf("walk %v: %v", tt.walk, r.statuses())
			}
			// the pseudo root and the export differ in fsid unless they are the same object
			r := e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_FSID))
			pseudo := decodeAttrs(t, r.Ops[1].Opgetattr.Resok4.Attributes, 0)
			ex := e.do(append(append([]nfs4.NfsArgop4{opPutRoot()}, ops[1:len(ops)-2]...), opGetAttr(nfs4.FATTR4_FSID))...)
			exAttrs := decodeAttrs(t, ex.Ops[len(ex.Ops)-1].Opgetattr.Resok4.Attributes, 0)
			if len(tt.walk) > 1 && pseudo.fsid == exAttrs.fsid {
				t.Errorf("pseudo and export share fsid %v", pseudo.fsid)
			}
			if len(tt.walk) == 1 && pseudo.fsid != exAttrs.fsid {
				t.Errorf("export at the root has two fsids %v and %v", pseudo.fsid, exAttrs.fsid)
			}
		})
	}
}
