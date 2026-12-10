package nfstest

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/beatglow/fs/internal/xdr"
	"github.com/beatglow/fs/nfs/internal/nfs4"
)

// noReaderAt hides everything but Read from an open file, forcing the
// server onto its sequential read path.
type noReaderAt struct{ f fs.File }

func (n noReaderAt) Stat() (fs.FileInfo, error) { return n.f.Stat() }
func (n noReaderAt) Read(p []byte) (int, error) { return n.f.Read(p) }
func (n noReaderAt) Close() error               { return n.f.Close() }

type sequentialFS struct{ fs.FS }

func (s sequentialFS) Open(name string) (fs.File, error) {
	f, err := s.FS.Open(name)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err == nil && info.IsDir() {
		return f, nil
	}
	return noReaderAt{f}, nil
}

// FuzzCompound feeds arbitrary COMPOUND arguments to the executor. Whatever
// the bytes are, the server must not panic, and an accepted call must give a
// well-formed reply.
func FuzzCompound(f *testing.F) {
	s := NewServer(f, testFS(), &Options{Memory: true})
	seed := func(ops ...nfs4.NfsArgop4) {
		args := &nfs4.COMPOUND4args{Tag: nfs4.Utf8strCs("fuzz")}
		args.Argarray = ops
		var e xdr.Encoder
		if err := args.MarshalXDR(&e); err != nil {
			f.Fatal(err)
		}
		f.Add(e.Bytes())
	}
	seed(opPutRoot(), opLookup("export"), opGetAttr(nfs4.FATTR4_TYPE, nfs4.FATTR4_SIZE), opGetFH())
	seed(opPutRoot(), opReadDir(0, nfs4.Verifier4{}, 4096, 4096, nfs4.FATTR4_TYPE))
	seed(opPutRoot(), opLookup("export"), opLookup("hello.txt"), opRead(anonymous, 0, 100), opAccess(7))
	seed(nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID, Opsetclientid: &nfs4.SETCLIENTID4args{}})
	seed(nfs4.NfsArgop4{Argop: nfs4.OP_EXCHANGE_ID, OpexchangeId: &nfs4.EXCHANGEID4args{StateProtect: nfs4.StateProtect4A{How: nfs4.SP4_NONE}}})
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, args []byte) {
		res, garbage := s.compound(nil, args, len(args)+40)
		if garbage {
			return
		}
		var out nfs4.COMPOUND4res
		d := xdr.NewDecoder(res, xdr.Limits{})
		if err := out.UnmarshalXDR(d); err != nil {
			t.Fatalf("reply does not decode: %v", err)
		}
		if d.Remaining() != 0 {
			t.Fatalf("%d trailing bytes in the reply", d.Remaining())
		}
		if n := len(out.Resarray); n > 0 && out.Status != nfs4.NFS4_OK && statusOf(out.Resarray[n-1]) != out.Status {
			t.Fatalf("compound status %v but last result %v", out.Status, statusOf(out.Resarray[n-1]))
		}
	})
}

func TestReadWithoutReaderAt(t *testing.T) {
	t.Parallel()
	fsys := testFS()
	e := newEnv(t, 0, sequentialFS{fsys}, &Options{MaxRead: 4096})
	got, _ := readAll(t, e, anonymous, e.fh("big.bin"), 1<<20)
	if string(got) != string(fsys["big.bin"].Data) {
		t.Errorf("sequential read returned %d wrong bytes", len(got))
	}
	r := e.do(opPutFH(e.fh("hello.txt")), opRead(anonymous, 6, 100))
	if ok := r.Ops[1].Opread.Resok4; string(ok.Data) != "world" || !ok.Eof {
		t.Errorf("read at offset: %q eof=%v", ok.Data, ok.Eof)
	}
}

func TestSpecialFileTypes(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{
		"pipe": {Mode: fs.ModeNamedPipe | 0o644},
		"sock": {Mode: fs.ModeSocket | 0o644},
		"chr":  {Mode: fs.ModeDevice | fs.ModeCharDevice | 0o644},
		"blk":  {Mode: fs.ModeDevice | 0o644},
	}
	want := map[string]nfs4.NfsFtype4{"pipe": nfs4.NF4FIFO, "sock": nfs4.NF4SOCK, "chr": nfs4.NF4CHR, "blk": nfs4.NF4BLK}
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, fsys, nil)
		for name, typ := range want {
			fh := e.fh(name)
			r := e.do(opPutFH(fh), opGetAttr(nfs4.FATTR4_TYPE), opRead(anonymous, 0, 1))
			if got := decodeAttrs(t, r.Ops[1].Opgetattr.Resok4.Attributes, minor).typ; got != typ {
				t.Errorf("%s: type %v, want %v", name, got, typ)
			}
			wantRead := nfs4.NFS4ERR_INVAL
			if minor >= 1 {
				wantRead = nfs4.NFS4ERR_WRONG_TYPE
			}
			if got := statusOf(r.Ops[2]); got != wantRead {
				t.Errorf("%s: READ %v, want %v", name, got, wantRead)
			}
		}
	})
}

// vanishingFS makes chosen paths fail to stat, as if they were removed
// after the directory was listed.
type vanishingFS struct {
	fs.FS
	gone map[string]bool
}

func (v vanishingFS) Lstat(name string) (fs.FileInfo, error) {
	if v.gone[name] {
		return nil, fs.ErrNotExist
	}
	return fs.Lstat(v.FS, name)
}

func (v vanishingFS) ReadLink(name string) (string, error) { return fs.ReadLink(v.FS, name) }

type bareFS struct{ fs.FS }

func TestFileSystemWithoutSymlinks(t *testing.T) {
	t.Parallel()
	// bareFS hides ReadLinkFS, so Lstat falls back to Stat and nothing is a symlink
	e := newEnv(t, 0, bareFS{testFS()}, nil)
	r := e.do(opPutRoot(), opLookup("export"), opLookup("hello.txt"), opGetAttr(nfs4.FATTR4_TYPE), opReadLink())
	if statusOf(r.Ops[4]) != nfs4.NFS4ERR_INVAL {
		t.Errorf("READLINK on a regular file: %v", r.statuses())
	}
}

func TestListedEntryVanishes(t *testing.T) {
	t.Parallel()
	fsys := testFS()
	v := vanishingFS{FS: fsys, gone: map[string]bool{}}
	e := newEnv(t, 0, v, nil)
	dir := e.fh("dir")
	e.srv.Update(func() { v.gone["dir/b.txt"] = true })
	t.Run("without rdattr_error the listing fails", func(t *testing.T) {
		r := e.do(opPutFH(dir), opReadDir(0, nfs4.Verifier4{}, 4096, 4096, nfs4.FATTR4_TYPE))
		if statusOf(r.Ops[1]) != nfs4.NFS4ERR_STALE {
			t.Errorf("status %v", r.statuses())
		}
	})
	t.Run("with rdattr_error the entry carries the error", func(t *testing.T) {
		r := e.do(opPutFH(dir), opReadDir(0, nfs4.Verifier4{}, 4096, 4096, nfs4.FATTR4_TYPE, nfs4.FATTR4_RDATTR_ERROR))
		p := pageOf(t, r.Ops[1])
		if len(p.names) != 3 {
			t.Fatalf("entries %v", p.names)
		}
		for i, name := range p.names {
			a := decodeAttrs(t, p.attrs[i], 0)
			switch name {
			case "b.txt":
				if len(a.seen) != 1 || a.rdattrErr != nfs4.NFS4ERR_STALE {
					t.Errorf("%s: attributes %v rdattr_error %v", name, a.seen, a.rdattrErr)
				}
			default:
				if len(a.seen) != 2 || a.rdattrErr != nfs4.NFS4_OK {
					t.Errorf("%s: attributes %v rdattr_error %v", name, a.seen, a.rdattrErr)
				}
			}
		}
	})
}
