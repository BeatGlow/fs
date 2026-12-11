package nfs3

import (
	"bytes"
	"errors"
	"testing"

	"github.com/BeatGlow/fs/internal/xdr"
)

func TestArgsRoundTrip(t *testing.T) {
	t.Parallel()
	h := NfsFh3{Data: fh}
	tests := []struct {
		name string
		run  func(*testing.T)
	}{
		{"GETATTR", func(t *testing.T) { roundTrip(t, GETATTR3args{Object: h}) }},
		{"LOOKUP", func(t *testing.T) { roundTrip(t, LOOKUP3args{What: Diropargs3{Dir: h, Name: "name"}}) }},
		{"ACCESS", func(t *testing.T) { roundTrip(t, ACCESS3args{Object: h, Access: ACCESS3_READ | ACCESS3_EXECUTE}) }},
		{"READLINK", func(t *testing.T) { roundTrip(t, READLINK3args{Symlink: h}) }},
		{"READ", func(t *testing.T) { roundTrip(t, READ3args{File: h, Offset: 1 << 40, Count: 65536}) }},
		{"READDIR", func(t *testing.T) {
			roundTrip(t, READDIR3args{Dir: h, Cookie: 5, Cookieverf: Cookieverf3(verf), Count: 4096})
		}},
		{"READDIRPLUS", func(t *testing.T) {
			roundTrip(t, READDIRPLUS3args{Dir: h, Cookie: 5, Cookieverf: Cookieverf3(verf), Dircount: 1024, Maxcount: 4096})
		}},
		{"FSSTAT", func(t *testing.T) { roundTrip(t, FSSTAT3args{Fsroot: h}) }},
		{"FSINFO", func(t *testing.T) { roundTrip(t, FSINFO3args{Fsroot: h}) }},
		{"PATHCONF", func(t *testing.T) { roundTrip(t, PATHCONF3args{Object: h}) }},
		{"MNT", func(t *testing.T) { roundTrip(t, Dirpath("/export/data")) }},
		{"GETPORT", func(t *testing.T) { roundTrip(t, Mapping{Prog: NFS_PROGRAM, Vers: NFS_V3, Prot: IPPROTO_TCP}) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.run(t)
		})
	}
}

func TestResultsRoundTrip(t *testing.T) {
	t.Parallel()
	attr := PostAttr(sampleAttr(4))
	tests := []struct {
		name string
		run  func(*testing.T)
	}{
		{"GETATTR ok", func(t *testing.T) {
			roundTrip(t, GETATTR3res{Resok: &GETATTR3resok{Attributes: *sampleAttr(1)}})
		}},
		{"GETATTR fail", func(t *testing.T) { roundTrip(t, GETATTR3res{Status: NFS3ERR_STALE}) }},
		{"LOOKUP ok", func(t *testing.T) {
			roundTrip(t, LOOKUP3res{Resok: &LOOKUP3resok{Object: NfsFh3{Data: fh}, ObjAttributes: attr, DirAttributes: PostAttr(nil)}})
		}},
		{"LOOKUP fail", func(t *testing.T) {
			roundTrip(t, LOOKUP3res{Status: NFS3ERR_NOENT, Resfail: &LOOKUP3resfail{Attributes: attr}})
		}},
		{"ACCESS ok", func(t *testing.T) {
			roundTrip(t, ACCESS3res{Resok: &ACCESS3resok{ObjAttributes: attr, Access: 3}})
		}},
		{"ACCESS fail", func(t *testing.T) {
			roundTrip(t, ACCESS3res{Status: NFS3ERR_IO, Resfail: &ACCESS3resfail{Attributes: attr}})
		}},
		{"READLINK ok", func(t *testing.T) {
			roundTrip(t, READLINK3res{Resok: &READLINK3resok{SymlinkAttributes: attr, Data: "target"}})
		}},
		{"READLINK fail", func(t *testing.T) {
			roundTrip(t, READLINK3res{Status: NFS3ERR_INVAL, Resfail: &READLINK3resfail{Attributes: attr}})
		}},
		{"READ ok", func(t *testing.T) {
			roundTrip(t, READ3res{Resok: &READ3resok{FileAttributes: attr, Count: 3, Eof: true, Data: []byte("abc")}})
		}},
		{"READ fail", func(t *testing.T) {
			roundTrip(t, READ3res{Status: NFS3ERR_ACCES, Resfail: &READ3resfail{Attributes: attr}})
		}},
		{"READDIR ok", func(t *testing.T) {
			p := &DirPage{DirAttr: sampleAttr(1), Verf: verf, Entries: entries(3, false), EOF: true}
			roundTrip(t, *p.ReaddirRes())
		}},
		{"READDIR fail", func(t *testing.T) {
			roundTrip(t, READDIR3res{Status: NFS3ERR_BAD_COOKIE, Resfail: &READDIR3resfail{Attributes: attr}})
		}},
		{"READDIRPLUS ok", func(t *testing.T) {
			p := &DirPage{DirAttr: sampleAttr(1), Verf: verf, Entries: entries(3, true)}
			roundTrip(t, *p.ReaddirplusRes())
		}},
		{"READDIRPLUS fail", func(t *testing.T) {
			roundTrip(t, READDIRPLUS3res{Status: NFS3ERR_NOTDIR, Resfail: &READDIRPLUS3resfail{Attributes: attr}})
		}},
		{"FSSTAT ok", func(t *testing.T) {
			roundTrip(t, FSSTAT3res{Resok: &FSSTAT3resok{ObjAttributes: attr, Tbytes: 1, Fbytes: 2, Abytes: 3, Tfiles: 4, Ffiles: 5, Afiles: 6, Invarsec: 7}})
		}},
		{"FSSTAT fail", func(t *testing.T) {
			roundTrip(t, FSSTAT3res{Status: NFS3ERR_STALE, Resfail: &FSSTAT3resfail{Attributes: attr}})
		}},
		{"FSINFO ok", func(t *testing.T) {
			roundTrip(t, FSINFO3res{Resok: &FSINFO3resok{ObjAttributes: attr, Rtmax: 1, Rtpref: 2, Rtmult: 3, Wtmax: 4, Wtpref: 5, Wtmult: 6, Dtpref: 7, Maxfilesize: 8, TimeDelta: Nfstime3{Seconds: 1, Nseconds: 2}, Properties: 9}})
		}},
		{"FSINFO fail", func(t *testing.T) {
			roundTrip(t, FSINFO3res{Status: NFS3ERR_SERVERFAULT, Resfail: &FSINFO3resfail{Attributes: attr}})
		}},
		{"PATHCONF ok", func(t *testing.T) {
			roundTrip(t, PATHCONF3res{Resok: &PATHCONF3resok{ObjAttributes: attr, Linkmax: 1, NameMax: 255, NoTrunc: true, ChownRestricted: true, CaseInsensitive: false, CasePreserving: true}})
		}},
		{"PATHCONF fail", func(t *testing.T) {
			roundTrip(t, PATHCONF3res{Status: NFS3ERR_BADHANDLE, Resfail: &PATHCONF3resfail{Attributes: attr}})
		}},
		{"MNT ok", func(t *testing.T) { roundTrip(t, *MntRes(fh, []int32{1, 390003})) }},
		{"MNT fail", func(t *testing.T) { roundTrip(t, Mountres3{FhsStatus: MNT3ERR_PERM}) }},
		{"EXPORT", func(t *testing.T) {
			roundTrip(t, *ExportRes([]Export{{Dir: "/a", Groups: []string{"x"}}, {Dir: "/b"}}))
		}},
		{"EXPORT empty", func(t *testing.T) { roundTrip(t, *ExportRes(nil)) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.run(t)
		})
	}
}

// TestWireFormat pins the encoding of a few messages to the bytes that
// RFC 1813 and RFC 1833 give them.
func TestWireFormat(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		m    xdr.Marshaler
		want []byte
	}{
		{"LOOKUP args", &LOOKUP3args{What: Diropargs3{Dir: NfsFh3{Data: []byte{1, 2, 3}}, Name: "ab"}},
			[]byte{0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 0, 2, 'a', 'b', 0, 0}},
		{"READ args", &READ3args{File: NfsFh3{Data: []byte{9}}, Offset: 0x0102030405060708, Count: 16},
			[]byte{0, 0, 0, 1, 9, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 16}},
		{"GETPORT args", &Mapping{Prog: 100003, Vers: 3, Prot: IPPROTO_TCP},
			[]byte{0, 1, 0x86, 0xa3, 0, 0, 0, 3, 0, 0, 0, 6, 0, 0, 0, 0}},
		{"GETATTR failure", &GETATTR3res{Status: NFS3ERR_STALE}, []byte{0, 0, 0, 70}},
		{"MNT failure", &Mountres3{FhsStatus: MNT3ERR_ACCES}, []byte{0, 0, 0, 13}},
		{"empty EXPORT", ExportRes(nil), []byte{0, 0, 0, 0}},
		{"EXPORT", ExportRes([]Export{{Dir: "/a", Groups: []string{"g"}}}),
			[]byte{0, 0, 0, 1, 0, 0, 0, 2, '/', 'a', 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 'g', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"port", func() xdr.Marshaler { p := PortRes(2049); return &p }(), []byte{0, 0, 8, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := marshal(t, tt.m); !bytes.Equal(got, tt.want) {
				t.Errorf("wire format:\n got % x\nwant % x", got, tt.want)
			}
		})
	}
}

func TestDecodeArgs(t *testing.T) {
	t.Parallel()
	good := marshal(t, &READ3args{File: NfsFh3{Data: fh}, Offset: 5, Count: 6})
	tests := []struct {
		name    string
		in      []byte
		wantErr error
	}{
		{"good", good, nil},
		{"trailing bytes", append(bytes.Clone(good), 0, 0, 0, 0), xdr.ErrInvalid},
		{"short", good[:len(good)-1], xdr.ErrShortBuffer},
		{"empty", nil, xdr.ErrShortBuffer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := DecodeArgs[READ3args](tt.in)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil || got.Offset != 5 || got.Count != 6 || !bytes.Equal(got.File.Data, fh) {
				t.Errorf("DecodeArgs = %+v, %v", got, err)
			}
		})
	}
}

// TestDecodeArgsNameLimit checks the bound on strings in call arguments.
func TestDecodeArgsNameLimit(t *testing.T) {
	t.Parallel()
	lookup := func(n int) []byte {
		var e xdr.Encoder
		e.Uint32(uint32(len(fh))) //nolint:gosec // fh is 8 bytes
		e.FixedOpaque(fh)
		e.Uint32(uint32(n)) //nolint:gosec // n is small
		e.FixedOpaque(make([]byte, n))
		return e.Bytes()
	}
	tests := []struct {
		name    string
		n       int
		wantErr error
	}{
		{"longest", MaxArgBytes, nil},
		{"too long", MaxArgBytes + 1, xdr.ErrTooLarge},
		{"huge", 1 << 20, xdr.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := DecodeArgs[LOOKUP3args](lookup(tt.n))
			if tt.wantErr == nil && err != nil || tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestEncodeResult(t *testing.T) {
	t.Parallel()
	if b, err := EncodeResult(nil); err != nil || b != nil {
		t.Errorf("EncodeResult(nil) = %x, %v", b, err)
	}
	if b, err := EncodeResult(&GETATTR3res{Status: NFS3ERR_IO}); err != nil || !bytes.Equal(b, []byte{0, 0, 0, 5}) {
		t.Errorf("EncodeResult = %x, %v", b, err)
	}
	// A union whose arm contradicts its status does not encode.
	if _, err := EncodeResult(&GETATTR3res{Status: NFS3_OK}); err == nil {
		t.Error("an OK status without a body encoded")
	}
}

func TestErrorResult(t *testing.T) {
	t.Parallel()
	procs := []uint32{
		NFSPROC3_GETATTR, NFSPROC3_LOOKUP, NFSPROC3_ACCESS, NFSPROC3_READLINK, NFSPROC3_READ,
		NFSPROC3_READDIR, NFSPROC3_READDIRPLUS, NFSPROC3_FSSTAT, NFSPROC3_FSINFO, NFSPROC3_PATHCONF,
	}
	for _, proc := range procs {
		for _, attr := range []*Fattr3{nil, sampleAttr(1)} {
			res, ok := ErrorResult(proc, NFS3ERR_IO, attr)
			if !ok {
				t.Errorf("procedure %d: no result", proc)
				continue
			}
			// The first word is the status; GETATTR has no attributes after it.
			b := marshal(t, res)
			if len(b) < 4 || b[3] != byte(NFS3ERR_IO) {
				t.Errorf("procedure %d: result % x", proc, b)
			}
			want := 8 // status and a post_op_attr without attributes
			switch {
			case proc == NFSPROC3_GETATTR:
				want = 4
			case attr != nil:
				want += 84
			}
			if len(b) != want {
				t.Errorf("procedure %d, attributes %v: %d bytes, want %d", proc, attr != nil, len(b), want)
			}
		}
	}
	for _, tt := range []struct {
		proc uint32
		st   Nfsstat3
	}{{NFSPROC3_NULL, NFS3ERR_IO}, {NFSPROC3_GETATTR, NFS3_OK}, {NFSPROC3_WRITE, NFS3ERR_IO}} {
		if res, ok := ErrorResult(tt.proc, tt.st, nil); ok || res != nil {
			t.Errorf("ErrorResult(%d, %v) = %v, %v", tt.proc, tt.st, res, ok)
		}
	}
}

func TestConstants(t *testing.T) {
	t.Parallel()
	// Numbers from RFC 1813 section 3 and appendix I and RFC 1833 section 3.
	if NFS_PROGRAM != 100003 || NFS_V3 != 3 || MOUNT_PROGRAM != 100005 || MOUNT_V3 != 3 || PMAP_PROG != 100000 || PMAP_VERS != 2 {
		t.Error("program or version numbers differ from the specifications")
	}
	if NFSPROC3_GETATTR != 1 || NFSPROC3_LOOKUP != 3 || NFSPROC3_ACCESS != 4 || NFSPROC3_READLINK != 5 || NFSPROC3_READ != 6 ||
		NFSPROC3_READDIR != 16 || NFSPROC3_READDIRPLUS != 17 || NFSPROC3_FSSTAT != 18 || NFSPROC3_FSINFO != 19 || NFSPROC3_PATHCONF != 20 {
		t.Error("NFS procedure numbers differ from RFC 1813")
	}
	if MOUNTPROC3_MNT != 1 || MOUNTPROC3_UMNT != 3 || MOUNTPROC3_EXPORT != 5 || PMAPPROC_GETPORT != 3 {
		t.Error("MOUNT or portmapper procedure numbers differ from the specifications")
	}
	if NFS3_FHSIZE != 64 || MaxHandle != 64 || MNTPATHLEN != 1024 || MNTNAMLEN != 255 || IPPROTO_TCP != 6 || IPPROTO_UDP != 17 {
		t.Error("constants differ from the specifications")
	}
	if NFS3ERR_BAD_COOKIE != 10003 || NFS3ERR_JUKEBOX != 10008 || MNT3ERR_NOTSUPP != 10004 {
		t.Error("status values differ from the specifications")
	}
}
