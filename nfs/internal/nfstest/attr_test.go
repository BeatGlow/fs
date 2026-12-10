package nfstest

import (
	"slices"
	"testing"

	"github.com/beatglow/fs/internal/xdr"
	"github.com/beatglow/fs/nfs/internal/nfs4"
)

// decoded holds the attributes a test cares about.
type decoded struct {
	mask      []uint32
	supported []uint32
	typ       nfs4.NfsFtype4
	fhExpire  uint32
	change    uint64
	size      uint64
	link      bool
	symlink   bool
	named     bool
	fsid      nfs4.Fsid4
	unique    bool
	lease     uint32
	rdattrErr nfs4.Nfsstat4
	fh        []byte
	fileid    uint64
	mode      uint32
	nlink     uint32
	owner     string
	group     string
	maxread   uint64
	maxname   uint32
	atime     nfs4.Nfstime4
	mtime     nfs4.Nfstime4
	ctime     nfs4.Nfstime4
	mounted   uint64
	exclcreat []uint32
	seen      []uint32
}

// decodeAttrs decodes fattr4 independently of the server's encoder table.
func decodeAttrs(t testing.TB, fa nfs4.Fattr4, _ uint32) decoded {
	t.Helper()
	d := xdr.NewDecoder(fa.AttrVals, xdr.Limits{})
	out := decoded{mask: fa.Attrmask}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("decode attrs: %v", err)
		}
	}
	for bit := range uint32(len(fa.Attrmask)) * 32 { //nolint:gosec // a bitmap is a few words
		if !hasBit(fa.Attrmask, bit) {
			continue
		}
		out.seen = append(out.seen, bit)
		var err error
		switch bit {
		case nfs4.FATTR4_SUPPORTED_ATTRS:
			var n int
			n, err = d.ArrayLen(0)
			check(err)
			for range n {
				w, err := d.Uint32()
				check(err)
				out.supported = append(out.supported, w)
			}
		case nfs4.FATTR4_TYPE:
			var v int32
			v, err = d.Int32()
			out.typ = nfs4.NfsFtype4(v)
		case nfs4.FATTR4_FH_EXPIRE_TYPE:
			out.fhExpire, err = d.Uint32()
		case nfs4.FATTR4_CHANGE:
			out.change, err = d.Uint64()
		case nfs4.FATTR4_SIZE:
			out.size, err = d.Uint64()
		case nfs4.FATTR4_LINK_SUPPORT:
			out.link, err = d.Bool()
		case nfs4.FATTR4_SYMLINK_SUPPORT:
			out.symlink, err = d.Bool()
		case nfs4.FATTR4_NAMED_ATTR:
			out.named, err = d.Bool()
		case nfs4.FATTR4_FSID:
			out.fsid.Major, err = d.Uint64()
			check(err)
			out.fsid.Minor, err = d.Uint64()
		case nfs4.FATTR4_UNIQUE_HANDLES:
			out.unique, err = d.Bool()
		case nfs4.FATTR4_LEASE_TIME:
			out.lease, err = d.Uint32()
		case nfs4.FATTR4_RDATTR_ERROR:
			var v int32
			v, err = d.Int32()
			out.rdattrErr = nfs4.Nfsstat4(v)
		case nfs4.FATTR4_FILEHANDLE:
			out.fh, err = d.Opaque(nfs4.NFS4_FHSIZE)
		case nfs4.FATTR4_CASE_INSENSITIVE, nfs4.FATTR4_CASE_PRESERVING, nfs4.FATTR4_CHOWN_RESTRICTED,
			nfs4.FATTR4_HOMOGENEOUS, nfs4.FATTR4_NO_TRUNC:
			_, err = d.Bool()
		case nfs4.FATTR4_FILEID:
			out.fileid, err = d.Uint64()
		case nfs4.FATTR4_MAXFILESIZE, nfs4.FATTR4_SPACE_USED:
			_, err = d.Uint64()
		case nfs4.FATTR4_MAXLINK:
			_, err = d.Uint32()
		case nfs4.FATTR4_MAXNAME:
			out.maxname, err = d.Uint32()
		case nfs4.FATTR4_MAXREAD:
			out.maxread, err = d.Uint64()
		case nfs4.FATTR4_MODE:
			out.mode, err = d.Uint32()
		case nfs4.FATTR4_NUMLINKS:
			out.nlink, err = d.Uint32()
		case nfs4.FATTR4_OWNER:
			out.owner, err = d.String(0)
		case nfs4.FATTR4_OWNER_GROUP:
			out.group, err = d.String(0)
		case nfs4.FATTR4_TIME_ACCESS, nfs4.FATTR4_TIME_METADATA, nfs4.FATTR4_TIME_MODIFY, nfs4.FATTR4_TIME_DELTA:
			var tm nfs4.Nfstime4
			tm.Seconds, err = d.Int64()
			check(err)
			tm.Nseconds, err = d.Uint32()
			switch bit {
			case nfs4.FATTR4_TIME_ACCESS:
				out.atime = tm
			case nfs4.FATTR4_TIME_METADATA:
				out.ctime = tm
			case nfs4.FATTR4_TIME_MODIFY:
				out.mtime = tm
			}
		case nfs4.FATTR4_MOUNTED_ON_FILEID:
			out.mounted, err = d.Uint64()
		case nfs4.FATTR4_SUPPATTR_EXCLCREAT:
			var n int
			n, err = d.ArrayLen(0)
			check(err)
			out.exclcreat = make([]uint32, n)
		default:
			t.Fatalf("attribute %d in mask but not decodable", bit)
		}
		check(err)
	}
	if d.Remaining() != 0 {
		t.Fatalf("%d bytes left after attributes %v", d.Remaining(), out.seen)
	}
	return out
}

func TestGetAttr(t *testing.T) {
	t.Parallel()
	all := []uint32{
		nfs4.FATTR4_SUPPORTED_ATTRS, nfs4.FATTR4_TYPE, nfs4.FATTR4_FH_EXPIRE_TYPE, nfs4.FATTR4_CHANGE, nfs4.FATTR4_SIZE,
		nfs4.FATTR4_LINK_SUPPORT, nfs4.FATTR4_SYMLINK_SUPPORT, nfs4.FATTR4_NAMED_ATTR, nfs4.FATTR4_FSID,
		nfs4.FATTR4_UNIQUE_HANDLES, nfs4.FATTR4_LEASE_TIME, nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FILEHANDLE,
		nfs4.FATTR4_FILEID, nfs4.FATTR4_MAXNAME, nfs4.FATTR4_MAXREAD, nfs4.FATTR4_MODE, nfs4.FATTR4_NUMLINKS,
		nfs4.FATTR4_OWNER, nfs4.FATTR4_OWNER_GROUP, nfs4.FATTR4_TIME_ACCESS, nfs4.FATTR4_TIME_METADATA,
		nfs4.FATTR4_TIME_MODIFY, nfs4.FATTR4_MOUNTED_ON_FILEID,
	}
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), &Options{LeaseTime: 90e9, MaxRead: 4096})
		tests := []struct {
			name  string
			path  []string
			check func(t *testing.T, a decoded)
		}{
			{"file", []string{"hello.txt"}, func(t *testing.T, a decoded) {
				if a.typ != nfs4.NF4REG || a.size != 11 || a.mode != 0o644 || a.nlink != 1 {
					t.Errorf("type %v size %d mode %o nlink %d", a.typ, a.size, a.mode, a.nlink)
				}
			}},
			{"directory", []string{"dir"}, func(t *testing.T, a decoded) {
				if a.typ != nfs4.NF4DIR || a.mode != 0o555 { // the mode MapFS gives implied directories
					t.Errorf("type %v mode %o", a.typ, a.mode)
				}
			}},
			{"directory with mode 0", []string{"zerodir"}, func(t *testing.T, a decoded) {
				if a.typ != nfs4.NF4DIR || a.mode != 0o755 {
					t.Errorf("type %v mode %o", a.typ, a.mode)
				}
			}},
			{"symlink", []string{"link"}, func(t *testing.T, a decoded) {
				if a.typ != nfs4.NF4LNK || a.size != uint64(len("hello.txt")) {
					t.Errorf("type %v size %d", a.typ, a.size)
				}
			}},
			{"explicit mode", []string{"exec.sh"}, func(t *testing.T, a decoded) {
				if a.mode != 0o755 {
					t.Errorf("mode %o", a.mode)
				}
			}},
			{"export root", nil, func(t *testing.T, a decoded) {
				if a.typ != nfs4.NF4DIR || a.fsid != (nfs4.Fsid4{Major: 1, Minor: 1}) {
					t.Errorf("type %v fsid %v", a.typ, a.fsid)
				}
			}},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				ops := []nfs4.NfsArgop4{opPutRoot(), opLookup("export")}
				for _, n := range tt.path {
					ops = append(ops, opLookup(n))
				}
				r := e.do(append(ops, opGetAttr(all...), opGetFH())...)
				if r.Status != nfs4.NFS4_OK {
					t.Fatalf("statuses %v", r.statuses())
				}
				fa := r.Ops[len(r.Ops)-2].Opgetattr.Resok4.Attributes
				a := decodeAttrs(t, fa, minor)
				if !slices.Equal(a.seen, all) {
					t.Errorf("returned attributes %v, want %v", a.seen, all)
				}
				if !sameBytes(a.fh, r.Ops[len(r.Ops)-1].Opgetfh.Resok4.Object) {
					t.Error("filehandle attribute differs from GETFH")
				}
				if a.lease != 90 || a.maxread != 4096 || a.maxname != 255 || a.owner == "" || a.group == "" ||
					!a.symlink || a.link || a.named || !a.unique || a.fhExpire != nfs4.FH4_PERSISTENT || a.rdattrErr != nfs4.NFS4_OK {
					t.Errorf("fixed attributes wrong: %+v", a)
				}
				tt.check(t, a)
				if !hasAll(a.supported, all) {
					t.Errorf("supported_attrs %v misses a returned attribute", a.supported)
				}
			})
		}
	})
}

func hasAll(bm, bits []uint32) bool {
	for _, b := range bits {
		if !hasBit(bm, b) {
			return false
		}
	}
	return true
}

func TestGetAttrOmitsUnsupported(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		// ACL (12), archive (14), and an attribute number far past any defined one
		r := e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_ACL, nfs4.FATTR4_ARCHIVE, 200, nfs4.FATTR4_TYPE))
		if r.Status != nfs4.NFS4_OK {
			t.Fatalf("unsupported attributes failed the call: %v", r.statuses())
		}
		a := decodeAttrs(t, r.Ops[1].Opgetattr.Resok4.Attributes, minor)
		if !slices.Equal(a.seen, []uint32{nfs4.FATTR4_TYPE}) {
			t.Errorf("returned %v, want only type", a.seen)
		}
		// nothing supported requested: empty mask, no values
		r = e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_ACL))
		fa := r.Ops[1].Opgetattr.Resok4.Attributes
		if len(fa.Attrmask) != 0 || len(fa.AttrVals) != 0 {
			t.Errorf("fattr = %+v, want empty", fa)
		}
		// no attributes requested
		r = e.do(opPutRoot(), opGetAttr())
		if fa := r.Ops[1].Opgetattr.Resok4.Attributes; len(fa.Attrmask) != 0 {
			t.Errorf("fattr = %+v, want empty", fa)
		}
	})
}

func TestSupportedAttrsByMinor(t *testing.T) {
	t.Parallel()
	want := map[uint32]bool{0: false, 1: true, 2: true}
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		r := e.do(opPutRoot(), opGetAttr(nfs4.FATTR4_SUPPORTED_ATTRS, nfs4.FATTR4_SUPPATTR_EXCLCREAT))
		a := decodeAttrs(t, r.Ops[1].Opgetattr.Resok4.Attributes, minor)
		if got := hasBit(a.supported, nfs4.FATTR4_SUPPATTR_EXCLCREAT); got != want[minor] {
			t.Errorf("supported has suppattr_exclcreat = %v, want %v", got, want[minor])
		}
		if got := hasBit(a.mask, nfs4.FATTR4_SUPPATTR_EXCLCREAT); got != want[minor] {
			t.Errorf("returned suppattr_exclcreat = %v, want %v", got, want[minor])
		}
		if !hasBit(a.supported, nfs4.FATTR4_SUPPORTED_ATTRS) || !hasBit(a.supported, nfs4.FATTR4_FILEHANDLE) {
			t.Errorf("mandatory attributes missing from %v", a.supported)
		}
	})
}

func TestChangeAttributeTracksDirectories(t *testing.T) {
	t.Parallel()
	fsys := testFS()
	e := newEnv(t, 0, fsys, nil)
	change := func() uint64 {
		r := e.do(opPutRoot(), opLookup("export"), opLookup("dir"), opGetAttr(nfs4.FATTR4_CHANGE))
		return decodeAttrs(t, r.Ops[3].Opgetattr.Resok4.Attributes, 0).change
	}
	before := change()
	if again := change(); again != before {
		t.Errorf("change moved without a change: %d vs %d", before, again)
	}
	e.srv.Update(func() { fsys["dir/new"] = fsys["dir/a.txt"] })
	if after := change(); after == before {
		t.Error("change did not move when the directory gained an entry")
	}
}
