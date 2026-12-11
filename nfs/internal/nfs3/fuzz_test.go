package nfs3

import (
	"reflect"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/internal/xdr"
)

// fuzzLimits are small so that the fuzzer reaches the limit checks quickly.
var fuzzLimits = xdr.Limits{MaxOpaque: 1 << 12, MaxArray: 1 << 8, MaxDepth: 1 << 8}

func seeds(f *testing.F, ms ...xdr.Marshaler) {
	f.Helper()
	f.Add([]byte{})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	for _, m := range ms {
		f.Add(marshal(f, m))
	}
}

// fuzzReply decodes in into a fresh value from newReply. A value that
// decodes must re-encode, when the type has an encoder, and decode again to
// the same value.
func fuzzGenerated[T any, P interface {
	*T
	xdr.Marshaler
	xdr.Unmarshaler
}](t *testing.T, in []byte) {
	t.Helper()
	var v T
	if err := P(&v).UnmarshalXDR(xdr.NewDecoder(in, fuzzLimits)); err != nil {
		return
	}
	var e xdr.Encoder
	if err := P(&v).MarshalXDR(&e); err != nil {
		return // a union that the encoder considers inconsistent
	}
	var again T
	if err := P(&again).UnmarshalXDR(xdr.NewDecoder(e.Bytes(), fuzzLimits)); err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	if !reflect.DeepEqual(v, again) {
		t.Fatalf("re-decoded value differs")
	}
}

func FuzzGetattrReply(f *testing.F) {
	seeds(f,
		&GETATTR3res{Resok: &GETATTR3resok{Attributes: *sampleAttr(1)}},
		&GETATTR3res{Status: NFS3ERR_STALE})
	f.Fuzz(func(t *testing.T, in []byte) { fuzzGenerated[GETATTR3res](t, in) })
}

func FuzzLookupReply(f *testing.F) {
	seeds(f,
		&LOOKUP3res{Resok: &LOOKUP3resok{Object: NfsFh3{Data: fh}, ObjAttributes: PostAttr(sampleAttr(1))}},
		&LOOKUP3res{Status: NFS3ERR_NOENT, Resfail: &LOOKUP3resfail{Attributes: PostAttr(sampleAttr(2))}})
	f.Fuzz(func(t *testing.T, in []byte) {
		fuzzGenerated[LOOKUP3res](t, in)
		var res LOOKUP3res
		if res.UnmarshalXDR(xdr.NewDecoder(in, fuzzLimits)) == nil && res.Resok != nil && len(res.Resok.Object.Data) > MaxHandle {
			t.Fatalf("handle of %d bytes", len(res.Resok.Object.Data))
		}
	})
}

func FuzzFsinfoReply(f *testing.F) {
	seeds(f,
		&FSINFO3res{Resok: &FSINFO3resok{ObjAttributes: PostAttr(sampleAttr(1)), Rtmax: 1 << 20, Properties: FSF3_LINK}},
		&FSINFO3res{Status: NFS3ERR_STALE, Resfail: &FSINFO3resfail{}})
	f.Fuzz(func(t *testing.T, in []byte) { fuzzGenerated[FSINFO3res](t, in) })
}

func FuzzReadReply(f *testing.F) {
	seeds(f,
		&READ3res{Resok: &READ3resok{FileAttributes: PostAttr(sampleAttr(1)), Count: 5, Eof: true, Data: []byte("hello")}},
		&READ3res{Resok: &READ3resok{Count: 0, Eof: true}},
		&READ3res{Status: NFS3ERR_IO, Resfail: &READ3resfail{}})
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, want := range []uint32{0, 5, 1 << 20} {
			r := readReply{want: want}
			if err := r.UnmarshalXDR(xdr.NewDecoder(in, fuzzLimits)); err != nil {
				continue
			}
			if r.status == NFS3_OK && uint32(len(r.data)) > want { //nolint:gosec // data is at most the 4 KiB limit
				t.Fatalf("%d bytes of data for a count of %d", len(r.data), want)
			}
		}
	})
}

func FuzzReadlinkReply(f *testing.F) {
	seeds(f,
		&READLINK3res{Resok: &READLINK3resok{SymlinkAttributes: PostAttr(sampleAttr(1)), Data: "../x"}},
		&READLINK3res{Status: NFS3ERR_INVAL, Resfail: &READLINK3resfail{}})
	f.Add(marshal(f, &READLINK3res{Resok: &READLINK3resok{Data: Nfspath3(strings.Repeat("a", MaxLinkLen+1))}}))
	f.Fuzz(func(t *testing.T, in []byte) {
		var r readlinkReply
		if err := r.UnmarshalXDR(xdr.NewDecoder(in, xdr.Limits{})); err != nil {
			return
		}
		if r.status == NFS3_OK && (r.target == "" || len(r.target) > MaxLinkLen) {
			t.Fatalf("target of %d bytes", len(r.target))
		}
	})
}

func fuzzDir(f *testing.F, plus bool) {
	page := &DirPage{DirAttr: sampleAttr(1), Verf: verf, Entries: entries(3, plus), EOF: true}
	if plus {
		seeds(f, page.ReaddirplusRes(), &READDIRPLUS3res{Status: NFS3ERR_NOTDIR, Resfail: &READDIRPLUS3resfail{}})
	} else {
		seeds(f, page.ReaddirRes(), &READDIR3res{Status: NFS3ERR_BAD_COOKIE, Resfail: &READDIR3resfail{}})
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, limit := range []uint32{0, 100, 1 << 20} {
			r := dirReply{plus: plus, limit: limit}
			if err := r.UnmarshalXDR(xdr.NewDecoder(in, fuzzLimits)); err != nil || r.status != NFS3_OK {
				continue
			}
			if len(r.page.Entries) > MaxDirEntries {
				t.Fatalf("%d entries", len(r.page.Entries))
			}
			size := 4 // the "no more entries" flag after the last entry
			for _, e := range r.page.Entries {
				if len(e.Name) > MaxNameLen {
					t.Fatalf("name of %d bytes", len(e.Name))
				}
				size += 24 + (len(e.Name)+3)&^3
			}
			if int64(size) > dirSlack(limit)+4 && len(r.page.Entries) > 0 {
				t.Fatalf("%d bytes of entries for a limit of %d", size, limit)
			}
		}
	})
}

func FuzzReaddirReply(f *testing.F)     { fuzzDir(f, false) }
func FuzzReaddirplusReply(f *testing.F) { fuzzDir(f, true) }

func FuzzMntReply(f *testing.F) {
	seeds(f, MntRes(fh, []int32{1, 6}), &Mountres3{FhsStatus: MNT3ERR_ACCES})
	f.Fuzz(func(t *testing.T, in []byte) {
		var r mntReply
		if err := r.UnmarshalXDR(xdr.NewDecoder(in, fuzzLimits)); err != nil || r.status != MNT3_OK {
			return
		}
		if len(r.Handle) == 0 || len(r.Handle) > MaxHandle || len(r.AuthFlavors) > MaxAuthFlavors {
			t.Fatalf("handle of %d bytes, %d flavors", len(r.Handle), len(r.AuthFlavors))
		}
		// What decoded is what a server would send.
		var res Mountres3
		if err := res.UnmarshalXDR(xdr.NewDecoder(in, fuzzLimits)); err != nil {
			t.Fatalf("generated decoder: %v", err)
		}
		if !reflect.DeepEqual([]byte(res.Mountinfo.Fhandle), r.Handle) {
			t.Fatalf("handles differ")
		}
	})
}

func FuzzExportReply(f *testing.F) {
	seeds(f, ExportRes(nil), ExportRes([]Export{{Dir: "/a", Groups: []string{"x", "y"}}, {Dir: "/b"}}))
	f.Fuzz(func(t *testing.T, in []byte) {
		var r exportReply
		if err := r.UnmarshalXDR(xdr.NewDecoder(in, fuzzLimits)); err != nil {
			return
		}
		groups := 0
		for _, e := range r.exports {
			if len(e.Dir) > MNTPATHLEN || len(e.Groups) > MaxExportGroups {
				t.Fatalf("export %q with %d groups", e.Dir, len(e.Groups))
			}
			groups += len(e.Groups)
		}
		if len(r.exports) > MaxExports || groups > MaxTotalGroups {
			t.Fatalf("%d exports, %d groups", len(r.exports), groups)
		}
		// The generated encoder produces the bytes that were decoded.
		var e xdr.Encoder
		if err := ExportRes(r.exports).MarshalXDR(&e); err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if string(e.Bytes()) != string(in[:len(e.Bytes())]) {
			t.Fatalf("re-encoded bytes differ")
		}
	})
}

func FuzzGetportReply(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 0, 8, 1})
	f.Add([]byte{0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		var r portReply
		d := xdr.NewDecoder(in, fuzzLimits)
		if err := r.UnmarshalXDR(d); err != nil {
			return
		}
		if d.Offset() != 4 {
			t.Fatalf("consumed %d bytes", d.Offset())
		}
	})
}
