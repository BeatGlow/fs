package nfstest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
)

var ctx = context.Background()

// v3env is a server with V3 on, one client per program, and the root handle
// of the export.
type v3env struct {
	t     testing.TB
	srv   *Server
	fsys  fstest.MapFS
	nfs   *sunrpc.Client
	mount *sunrpc.Client
	pmap  *sunrpc.Client
	root  []byte
}

func dialProgram(t testing.TB, s *Server, prog, vers uint32) *sunrpc.Client {
	t.Helper()
	c := sunrpc.NewClient(mustDial(t, s), sunrpc.Config{Prog: prog, Vers: vers, Cred: sunrpc.AuthNone()})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// newV3 starts a server with V3 set, whatever opts says, and mounts "/export".
func newV3(t testing.TB, fsys fstest.MapFS, opts *Options) *v3env {
	t.Helper()
	var o Options
	if opts != nil {
		o = *opts
	}
	o.V3 = true
	srv := NewServer(t, fsys, &o)
	e := &v3env{
		t:     t,
		srv:   srv,
		fsys:  fsys,
		nfs:   dialProgram(t, srv, nfs3.NFS_PROGRAM, nfs3.NFS_V3),
		mount: dialProgram(t, srv, nfs3.MOUNT_PROGRAM, nfs3.MOUNT_V3),
		pmap:  dialProgram(t, srv, nfs3.PMAP_PROG, nfs3.PMAP_VERS),
	}
	res, err := nfs3.Mnt(ctx, e.mount, srv.exportPath())
	if err != nil {
		t.Fatalf("MNT: %v", err)
	}
	e.root = res.Handle
	return e
}

// walk looks up the slash-separated path below the export root.
func (e *v3env) walk(p string) []byte {
	e.t.Helper()
	h := e.root
	if p == "" {
		return h
	}
	for name := range strings.SplitSeq(p, "/") {
		r, err := nfs3.Lookup(ctx, e.nfs, h, name)
		if err != nil {
			e.t.Fatalf("LOOKUP %q in %q: %v", name, p, err)
		}
		h = r.Handle
	}
	return h
}

// wantStatus checks that err is an NFSv3 failure with status st.
func wantStatus(t testing.TB, err error, st nfs3.Nfsstat3) {
	t.Helper()
	var ne *nfs3.Error
	if !errors.As(err, &ne) || ne.Status != st {
		t.Errorf("err = %v, want status %v", err, st)
	}
}

// rawResult captures a whole result without decoding it.
type rawResult []byte

func (r *rawResult) UnmarshalXDR(d *xdr.Decoder) error {
	b, err := d.FixedOpaque(d.Remaining())
	*r = bytes.Clone(b)
	return err
}

func v3TestFS() fstest.MapFS {
	m := testFS()
	m["stamped"] = &fstest.MapFile{Data: []byte("x"), ModTime: time.Unix(1_700_000_123, 456)}
	m["negtime"] = &fstest.MapFile{Data: []byte("x"), ModTime: time.Unix(-5, 0)}
	return m
}

func TestV3Null(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	if err := nfs3.Null(ctx, e.nfs); err != nil {
		t.Fatalf("NULL: %v", err)
	}
	if err := nfs3.MountNull(ctx, e.mount); err != nil {
		t.Fatalf("MOUNT NULL: %v", err)
	}
	if err := nfs3.PortmapNull(ctx, e.pmap); err != nil {
		t.Fatalf("PMAP NULL: %v", err)
	}
	calls := e.srv.Stats().Calls
	for _, k := range []string{"v3:NULL", "mount:NULL", "pmap:NULL"} {
		if calls[k] != 1 {
			t.Errorf("Calls[%q] = %d, want 1", k, calls[k])
		}
	}
}

func TestV3Getattr(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	tests := []struct {
		path  string
		typ   nfs3.Ftype3
		mode  uint32
		size  uint64
		nlink uint32
	}{
		{"", nfs3.NF3DIR, 0o555, dirSize, 2},
		{"hello.txt", nfs3.NF3REG, 0o644, 11, 1},
		{"exec.sh", nfs3.NF3REG, 0o755, 10, 1},
		{"secret", nfs3.NF3REG, 0o200, 4, 1},
		{"empty", nfs3.NF3REG, 0o644, 0, 1},
		{"dir", nfs3.NF3DIR, 0o555, dirSize, 2},
		{"link", nfs3.NF3LNK, 0o777, uint64(len("hello.txt")), 1},
		{"dir/sub/c", nfs3.NF3REG, 0o644, 3, 1},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			a, err := nfs3.Getattr(ctx, e.nfs, e.walk(tt.path))
			if err != nil {
				t.Fatal(err)
			}
			if a.Type != tt.typ || uint32(a.Mode) != tt.mode || uint64(a.Size) != tt.size || uint64(a.Used) != tt.size || uint32(a.Nlink) != tt.nlink {
				t.Errorf("attr = type %v mode %o size %d used %d nlink %d, want %v %o %d %d %d",
					a.Type, a.Mode, a.Size, a.Used, a.Nlink, tt.typ, tt.mode, tt.size, tt.size, tt.nlink)
			}
			if a.Uid != 0 || a.Gid != 0 || a.Fileid == 0 || a.Fsid == 0 {
				t.Errorf("uid %d gid %d fileid %d fsid %d", a.Uid, a.Gid, a.Fileid, a.Fsid)
			}
		})
	}
}

func TestV3Times(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	tests := []struct {
		path string
		want nfs3.Nfstime3
	}{
		{"stamped", nfs3.Nfstime3{Seconds: 1_700_000_123, Nseconds: 456}},
		{"negtime", nfs3.Nfstime3{}},
		{"hello.txt", nfs3.Nfstime3{}},
	}
	for _, tt := range tests {
		a, err := nfs3.Getattr(ctx, e.nfs, e.walk(tt.path))
		if err != nil {
			t.Fatal(err)
		}
		if a.Atime != tt.want || a.Mtime != tt.want || a.Ctime != tt.want {
			t.Errorf("%s: times = %v %v %v, want %v", tt.path, a.Atime, a.Mtime, a.Ctime, tt.want)
		}
	}
}

func TestV3SharesHandlesWithV4(t *testing.T) {
	t.Parallel()
	e4 := newEnv(t, 1, v3TestFS(), &Options{V3: true})
	c3 := dialProgram(t, e4.srv, nfs3.NFS_PROGRAM, nfs3.NFS_V3)
	m3 := dialProgram(t, e4.srv, nfs3.MOUNT_PROGRAM, nfs3.MOUNT_V3)
	mnt, err := nfs3.Mnt(ctx, m3, "/export")
	if err != nil {
		t.Fatal(err)
	}
	r, err := nfs3.Lookup(ctx, c3, mnt.Handle, "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	rep := e4.do(opPutFH(r.Handle), opGetAttr())
	if rep.Status != 0 {
		t.Errorf("v4 PUTFH of a v3 handle: %v", rep.statuses())
	}
}

func TestV3Lookup(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	dir := e.walk("dir")
	sub := e.walk("dir/sub")
	file := e.walk("hello.txt")
	tests := []struct {
		name   string
		dir    []byte
		lookup string
		want   nfs3.Nfsstat3
		same   []byte // handle the result must equal, for "." and ".."
	}{
		{"file", e.root, "hello.txt", nfs3.NFS3_OK, nil},
		{"subdir", dir, "sub", nfs3.NFS3_OK, nil},
		{"dot", dir, ".", nfs3.NFS3_OK, dir},
		{"dotdot", sub, "..", nfs3.NFS3_OK, dir},
		{"dotdot of export root", e.root, "..", nfs3.NFS3_OK, e.root},
		{"dot of root", e.root, ".", nfs3.NFS3_OK, e.root},
		{"missing", dir, "nope", nfs3.NFS3ERR_NOENT, nil},
		{"in a file", file, "x", nfs3.NFS3ERR_NOTDIR, nil},
		{"in a symlink", e.walk("dirlink"), "a.txt", nfs3.NFS3ERR_NOTDIR, nil},
		{"empty name", dir, "", nfs3.NFS3ERR_INVAL, nil},
		{"long name", dir, strings.Repeat("n", 256), nfs3.NFS3ERR_NAMETOOLONG, nil},
		{"slash", dir, "a/b", nfs3.NFS3ERR_INVAL, nil},
		{"short handle", []byte{1, 2, 3}, "a", nfs3.NFS3ERR_BADHANDLE, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			args := nfs3.LOOKUP3args{What: nfs3.Diropargs3{Dir: nfs3.NfsFh3{Data: tt.dir}, Name: nfs3.Filename3(tt.lookup)}}
			var res nfs3.LOOKUP3res
			if err := e.nfs.Call(ctx, nfs3.NFSPROC3_LOOKUP, &args, &res); err != nil {
				t.Fatal(err)
			}
			if res.Status != tt.want {
				t.Fatalf("status = %v, want %v", res.Status, tt.want)
			}
			switch {
			case tt.want != nfs3.NFS3_OK:
				if res.Resfail == nil {
					t.Error("failure without a resfail arm")
				}
			case tt.same != nil && !bytes.Equal(res.Resok.Object.Data, tt.same):
				t.Errorf("handle = %x, want %x", res.Resok.Object.Data, tt.same)
			case !res.Resok.ObjAttributes.AttributesFollow || !res.Resok.DirAttributes.AttributesFollow:
				t.Error("attributes missing from a successful LOOKUP")
			}
		})
	}
}

func TestV3LookupFailureCarriesDirAttrs(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	args := nfs3.LOOKUP3args{What: nfs3.Diropargs3{Dir: nfs3.NfsFh3{Data: e.root}, Name: "nope"}}
	var res nfs3.LOOKUP3res
	if err := e.nfs.Call(ctx, nfs3.NFSPROC3_LOOKUP, &args, &res); err != nil {
		t.Fatal(err)
	}
	if res.Resfail == nil || !res.Resfail.Attributes.AttributesFollow {
		t.Errorf("resfail = %+v, want the directory attributes", res.Resfail)
	}
}

func TestV3StaleAndBadHandles(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	gone := e.walk("hello.txt")
	e.srv.Update(func() { delete(e.fsys, "hello.txt") })
	unissued := bytes.Clone(e.root)
	unissued[len(unissued)-1] ^= 0x7f
	otherBoot := bytes.Clone(e.root)
	otherBoot[5] ^= 0xff
	tests := []struct {
		name string
		fh   []byte
		want nfs3.Nfsstat3
	}{
		{"removed", gone, nfs3.NFS3ERR_STALE},
		{"never issued", unissued, nfs3.NFS3ERR_STALE},
		{"other boot", otherBoot, nfs3.NFS3ERR_STALE},
		{"short", []byte{1}, nfs3.NFS3ERR_BADHANDLE},
		{"wrong magic", bytes.Repeat([]byte{9}, fhSize), nfs3.NFS3ERR_BADHANDLE},
		{"empty", nil, nfs3.NFS3ERR_BADHANDLE},
	}
	calls := map[string]func(fh []byte) error{
		"GETATTR":  func(fh []byte) error { _, err := nfs3.Getattr(ctx, e.nfs, fh); return err },
		"ACCESS":   func(fh []byte) error { _, err := nfs3.Access(ctx, e.nfs, fh, 1); return err },
		"READLINK": func(fh []byte) error { _, err := nfs3.Readlink(ctx, e.nfs, fh); return err },
		"READ":     func(fh []byte) error { _, err := nfs3.Read(ctx, e.nfs, fh, 0, 10); return err },
		"READDIR": func(fh []byte) error {
			_, err := nfs3.Readdir(ctx, e.nfs, fh, 0, [8]byte{}, 1024)
			return err
		},
		"READDIRPLUS": func(fh []byte) error {
			_, err := nfs3.Readdirplus(ctx, e.nfs, fh, 0, [8]byte{}, 1024, 4096)
			return err
		},
		"FSSTAT":   func(fh []byte) error { _, err := nfs3.Fsstat(ctx, e.nfs, fh); return err },
		"FSINFO":   func(fh []byte) error { _, err := nfs3.Fsinfo(ctx, e.nfs, fh); return err },
		"PATHCONF": func(fh []byte) error { _, err := nfs3.Pathconf(ctx, e.nfs, fh); return err },
		"LOOKUP":   func(fh []byte) error { _, err := nfs3.Lookup(ctx, e.nfs, fh, "x"); return err },
	}
	for proc, call := range calls {
		for _, tt := range tests {
			t.Run(proc+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				wantStatus(t, call(tt.fh), tt.want)
			})
		}
	}
}

func TestV3Access(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	const all = nfs3.ACCESS3_READ | nfs3.ACCESS3_LOOKUP | nfs3.ACCESS3_MODIFY | nfs3.ACCESS3_EXTEND | nfs3.ACCESS3_DELETE | nfs3.ACCESS3_EXECUTE
	tests := []struct {
		path string
		mask uint32
		want uint32
	}{
		{"hello.txt", all, nfs3.ACCESS3_READ},
		{"exec.sh", all, nfs3.ACCESS3_READ | nfs3.ACCESS3_EXECUTE},
		{"dir", all, nfs3.ACCESS3_READ | nfs3.ACCESS3_LOOKUP},
		{"secret", all, 0},
		{"hello.txt", nfs3.ACCESS3_MODIFY, 0},
		{"hello.txt", nfs3.ACCESS3_READ, nfs3.ACCESS3_READ},
	}
	for _, tt := range tests {
		got, err := nfs3.Access(ctx, e.nfs, e.walk(tt.path), tt.mask)
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("ACCESS %s mask %#x = %#x, want %#x", tt.path, tt.mask, got, tt.want)
		}
	}
}

func TestV3Readlink(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	got, err := nfs3.Readlink(ctx, e.nfs, e.walk("link"))
	if err != nil || got != "hello.txt" {
		t.Errorf("READLINK = %q, %v", got, err)
	}
	for _, p := range []string{"hello.txt", "dir", ""} {
		_, err := nfs3.Readlink(ctx, e.nfs, e.walk(p))
		wantStatus(t, err, nfs3.NFS3ERR_INVAL)
	}
}

func TestV3Read(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), &Options{MaxRead: 4096})
	big := e.fsys["big.bin"].Data
	tests := []struct {
		name    string
		path    string
		off     uint64
		count   uint32
		want    []byte
		eof     bool
		wantErr nfs3.Nfsstat3
	}{
		{name: "whole", path: "hello.txt", count: 100, want: []byte("hello world"), eof: true},
		{name: "exact count", path: "hello.txt", count: 11, want: []byte("hello world"), eof: true},
		{name: "partial", path: "hello.txt", count: 5, want: []byte("hello")},
		{name: "offset", path: "hello.txt", off: 6, count: 100, want: []byte("world"), eof: true},
		{name: "at end", path: "hello.txt", off: 11, count: 10, want: nil, eof: true},
		{name: "past end", path: "hello.txt", off: 1 << 40, count: 10, want: nil, eof: true},
		{name: "empty file", path: "empty", count: 10, want: nil, eof: true},
		{name: "zero count", path: "hello.txt", count: 0, want: nil},
		{name: "capped at MaxRead", path: "big.bin", off: 100, count: 1 << 20, want: big[100 : 100+4096]},
		{name: "last chunk", path: "big.bin", off: uint64(len(big)) - 10, count: 4096, want: big[len(big)-10:], eof: true},
		{name: "directory", path: "dir", count: 10, wantErr: nfs3.NFS3ERR_ISDIR},
		{name: "symlink", path: "link", count: 10, wantErr: nfs3.NFS3ERR_INVAL},
		{name: "unreadable", path: "secret", count: 10, wantErr: nfs3.NFS3ERR_ACCES},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := nfs3.Read(ctx, e.nfs, e.walk(tt.path), tt.off, tt.count)
			if tt.wantErr != 0 {
				wantStatus(t, err, tt.wantErr)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(r.Data, tt.want) || r.EOF != tt.eof || r.Attr == nil {
				t.Errorf("READ = %d bytes eof=%v attr=%v, want %d bytes eof=%v", len(r.Data), r.EOF, r.Attr, len(tt.want), tt.eof)
			}
		})
	}
}

func TestV3Fsinfo(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), &Options{MaxRead: 8192})
	for _, p := range []string{"", "hello.txt"} {
		r, err := nfs3.Fsinfo(ctx, e.nfs, e.walk(p))
		if err != nil {
			t.Fatal(err)
		}
		if r.Rtmax != 8192 || r.Rtpref != 8192 || r.Dtpref == 0 || r.Maxfilesize == 0 || r.Properties&nfs3.FSF3_HOMOGENEOUS == 0 || r.Properties&nfs3.FSF3_SYMLINK == 0 || r.Properties&nfs3.FSF3_LINK != 0 {
			t.Errorf("FSINFO %q = %+v", p, r)
		}
		if !r.ObjAttributes.AttributesFollow {
			t.Errorf("FSINFO %q has no attributes", p)
		}
	}
}

func TestV3FsstatAndPathconf(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	st, err := nfs3.Fsstat(ctx, e.nfs, e.root)
	if err != nil {
		t.Fatal(err)
	}
	if st.Tbytes == 0 || st.Tfiles == 0 || !st.ObjAttributes.AttributesFollow {
		t.Errorf("FSSTAT = %+v", st)
	}
	pc, err := nfs3.Pathconf(ctx, e.nfs, e.walk("dir"))
	if err != nil {
		t.Fatal(err)
	}
	if pc.NameMax != maxName || pc.Linkmax == 0 || !pc.NoTrunc || !pc.CasePreserving || pc.CaseInsensitive {
		t.Errorf("PATHCONF = %+v", pc)
	}
}

// listing reads a whole directory page by page and returns the pages.
func (e *v3env) listing(h []byte, plus bool, dircount, count uint32) (pages []*nfs3.DirPage, err error) {
	var cookie uint64
	var verf [nfs3.NFS3_COOKIEVERFSIZE]byte
	for range 1000 {
		var p *nfs3.DirPage
		if plus {
			p, err = nfs3.Readdirplus(ctx, e.nfs, h, cookie, verf, dircount, count)
		} else {
			p, err = nfs3.Readdir(ctx, e.nfs, h, cookie, verf, count)
		}
		if err != nil {
			return pages, err
		}
		pages = append(pages, p)
		if p.EOF {
			return pages, nil
		}
		if len(p.Entries) == 0 {
			return pages, errors.New("empty page without EOF")
		}
		cookie, verf = p.Entries[len(p.Entries)-1].Cookie, p.Verf
	}
	return pages, errors.New("listing does not end")
}

func pageNames(pages []*nfs3.DirPage) []string {
	var names []string
	for _, p := range pages {
		for _, en := range p.Entries {
			names = append(names, en.Name)
		}
	}
	return names
}

func TestV3Readdir(t *testing.T) {
	t.Parallel()
	manyNames := func() []string {
		var n []string
		for i := range 250 {
			n = append(n, fmt.Sprintf("f%03d", i))
		}
		return n
	}()
	tests := []struct {
		name     string
		opts     *Options
		path     string
		plus     bool
		dircount uint32
		count    uint32
		want     []string
		minPages int
		maxPages int
	}{
		{name: "small dir", path: "dir", count: 4096, want: []string{"a.txt", "b.txt", "sub"}, minPages: 1, maxPages: 1},
		{name: "small dir plus", path: "dir", plus: true, dircount: 4096, count: 8192, want: []string{"a.txt", "b.txt", "sub"}, minPages: 1, maxPages: 1},
		{name: "empty dir", path: "zerodir", count: 4096, want: nil, minPages: 1, maxPages: 1},
		{name: "empty dir plus", path: "zerodir", plus: true, dircount: 4096, count: 8192, want: nil, minPages: 1, maxPages: 1},
		{name: "capped by ReaddirMax", path: "many", count: 1 << 20, want: manyNames, minPages: 3, maxPages: 3},
		{name: "plus capped by ReaddirMax", path: "many", plus: true, dircount: 1 << 20, count: 1 << 20, want: manyNames, minPages: 3, maxPages: 3},
		{name: "custom ReaddirMax", opts: &Options{ReaddirMax: 7}, path: "many", count: 1 << 20, want: manyNames, minPages: 36, maxPages: 36},
		{name: "byte limited", path: "many", count: 300, want: manyNames, minPages: 20},
		{name: "plus byte limited", path: "many", plus: true, dircount: 1 << 20, count: 1000, want: manyNames, minPages: 40},
		{name: "plus dircount limited", path: "many", plus: true, dircount: 60, count: 1 << 20, want: manyNames, minPages: 100},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newV3(t, v3TestFS(), tt.opts)
			pages, err := e.listing(e.walk(tt.path), tt.plus, tt.dircount, tt.count)
			if err != nil {
				t.Fatal(err)
			}
			if got := pageNames(pages); !slices.Equal(got, tt.want) {
				t.Errorf("names = %v, want %v", got, tt.want)
			}
			if len(pages) < tt.minPages || (tt.maxPages > 0 && len(pages) > tt.maxPages) {
				t.Errorf("%d pages, want %d to %d", len(pages), tt.minPages, tt.maxPages)
			}
			limit := tt.count
			for _, p := range pages {
				if p.DirAttr == nil {
					t.Error("page without directory attributes")
				}
				var b []byte
				if tt.plus {
					b, err = nfs3.EncodeResult(p.ReaddirplusRes())
				} else {
					b, err = nfs3.EncodeResult(p.ReaddirRes())
				}
				if err != nil || len(b) > int(limit) {
					t.Errorf("reply of %d bytes (%v), limit %d", len(b), err, limit)
				}
			}
		})
	}
}

func TestV3ReaddirplusEntries(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	pages, err := e.listing(e.walk("dir"), true, 4096, 8192)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range pages[0].Entries {
		if en.Attr == nil || en.Handle == nil || uint64(en.Attr.Fileid) != en.FileID {
			t.Fatalf("entry %q = %+v", en.Name, en)
		}
		got, err := nfs3.Getattr(ctx, e.nfs, en.Handle)
		if err != nil || *got != *en.Attr {
			t.Errorf("GETATTR of the handle of %q = %+v, %v; entry has %+v", en.Name, got, err, en.Attr)
		}
	}
	// A plain READDIR carries neither.
	plain, err := e.listing(e.walk("dir"), false, 0, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if en := plain[0].Entries[0]; en.Attr != nil || en.Handle != nil {
		t.Errorf("READDIR entry = %+v, want no attributes or handle", en)
	}
}

func TestV3ReaddirErrors(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), &Options{ReaddirMax: 10})
	many := e.walk("many")
	first, err := nfs3.Readdir(ctx, e.nfs, many, 0, [8]byte{}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	cookie := first.Entries[len(first.Entries)-1].Cookie
	wrongVerf := first.Verf
	wrongVerf[0] ^= 1
	tests := []struct {
		name   string
		h      []byte
		cookie uint64
		verf   [8]byte
		count  uint32
		want   nfs3.Nfsstat3
	}{
		{"cookie 1", many, 1, first.Verf, 4096, nfs3.NFS3ERR_BAD_COOKIE},
		{"cookie 2", many, 2, first.Verf, 4096, nfs3.NFS3ERR_BAD_COOKIE},
		{"cookie past the end", many, 100_000, first.Verf, 4096, nfs3.NFS3ERR_BAD_COOKIE},
		{"wrong verifier", many, cookie, wrongVerf, 4096, nfs3.NFS3ERR_BAD_COOKIE},
		{"no verifier", many, cookie, [8]byte{}, 4096, nfs3.NFS3ERR_BAD_COOKIE},
		{"count too small", many, 0, first.Verf, 30, nfs3.NFS3ERR_TOOSMALL},
		{"file", e.walk("hello.txt"), 0, [8]byte{}, 4096, nfs3.NFS3ERR_NOTDIR},
		{"symlink", e.walk("dirlink"), 0, [8]byte{}, 4096, nfs3.NFS3ERR_NOTDIR},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := nfs3.Readdir(ctx, e.nfs, tt.h, tt.cookie, tt.verf, tt.count)
			wantStatus(t, err, tt.want)
			_, err = nfs3.Readdirplus(ctx, e.nfs, tt.h, tt.cookie, tt.verf, tt.count, tt.count)
			wantStatus(t, err, tt.want)
		})
	}
	if _, err := nfs3.Readdir(ctx, e.nfs, many, cookie, first.Verf, 4096); err != nil {
		t.Errorf("the right cookie and verifier: %v", err)
	}
}

func TestV3ReaddirVerifierChangesAfterUpdate(t *testing.T) {
	t.Parallel()
	for _, plus := range []bool{false, true} {
		t.Run(fmt.Sprintf("plus=%v", plus), func(t *testing.T) {
			t.Parallel()
			e := newV3(t, v3TestFS(), &Options{ReaddirMax: 10})
			many := e.walk("many")
			page := func(cookie uint64, verf [8]byte) (*nfs3.DirPage, error) {
				if plus {
					return nfs3.Readdirplus(ctx, e.nfs, many, cookie, verf, 4096, 8192)
				}
				return nfs3.Readdir(ctx, e.nfs, many, cookie, verf, 4096)
			}
			first, err := page(0, [8]byte{})
			if err != nil {
				t.Fatal(err)
			}
			cookie := first.Entries[len(first.Entries)-1].Cookie
			e.srv.Update(func() { e.fsys["many/g000"] = &fstest.MapFile{Data: []byte("new")} })
			_, err = page(cookie, first.Verf)
			wantStatus(t, err, nfs3.NFS3ERR_BAD_COOKIE)
			fresh, err := page(0, [8]byte{})
			if err != nil {
				t.Fatal(err)
			}
			if fresh.Verf == first.Verf {
				t.Error("verifier did not change when an entry was added")
			}
			if _, err := page(fresh.Entries[len(fresh.Entries)-1].Cookie, fresh.Verf); err != nil {
				t.Errorf("continuing with the new verifier: %v", err)
			}
		})
	}
}

func TestV3NoReaddirplus(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), &Options{NoReaddirplus: true})
	_, err := nfs3.Readdirplus(ctx, e.nfs, e.root, 0, [8]byte{}, 4096, 8192)
	wantStatus(t, err, nfs3.NFS3ERR_NOTSUPP)
	if _, err := nfs3.Readdir(ctx, e.nfs, e.root, 0, [8]byte{}, 4096); err != nil {
		t.Errorf("READDIR: %v", err)
	}
	if n := e.srv.Stats().Calls["v3:READDIRPLUS"]; n != 1 {
		t.Errorf("READDIRPLUS calls = %d, want 1", n)
	}
}

func TestV3RenamedEntries(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	e := newV3(t, v3TestFS(), &Options{Faults: f})
	f.RenameDirEntries(map[string]string{"a.txt": "", "b.txt": "x/y"})
	for _, plus := range []bool{false, true} {
		pages, err := e.listing(e.walk("dir"), plus, 4096, 8192)
		if err != nil {
			t.Fatal(err)
		}
		if got := pageNames(pages); !slices.Equal(got, []string{"", "x/y", "sub"}) {
			t.Errorf("plus=%v: names = %q", plus, got)
		}
	}
}

func TestV3WriteProceduresAreReadOnly(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	h := e.walk("hello.txt")
	tests := []struct {
		proc  uint32
		words int // words of weak cache consistency data after the status
	}{
		{nfs3.NFSPROC3_SETATTR, 2},
		{nfs3.NFSPROC3_WRITE, 2},
		{nfs3.NFSPROC3_CREATE, 2},
		{nfs3.NFSPROC3_MKDIR, 2},
		{nfs3.NFSPROC3_SYMLINK, 2},
		{nfs3.NFSPROC3_MKNOD, 2},
		{nfs3.NFSPROC3_REMOVE, 2},
		{nfs3.NFSPROC3_RMDIR, 2},
		{nfs3.NFSPROC3_RENAME, 4},
		{nfs3.NFSPROC3_LINK, 3},
		{nfs3.NFSPROC3_COMMIT, 2},
	}
	for _, tt := range tests {
		t.Run(v3ProcNames[tt.proc], func(t *testing.T) {
			t.Parallel()
			var res rawResult
			args := nfs3.GETATTR3args{Object: nfs3.NfsFh3{Data: h}} // the server ignores the arguments
			if err := e.nfs.Call(ctx, tt.proc, &args, &res); err != nil {
				t.Fatal(err)
			}
			words := u32s(res)
			if len(words) != 1+tt.words || words[0] != uint32(nfs3.NFS3ERR_ROFS) {
				t.Errorf("result words = %v, want ROFS and %d empty words", words, tt.words)
			}
		})
	}
}

func TestV3UnknownProcedureAndGarbage(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	err := e.nfs.Call(ctx, 22, nil, nil)
	var ae *sunrpc.AcceptError
	if !errors.As(err, &ae) || ae.Stat != sunrpc.ProcUnavail {
		t.Errorf("procedure 22: %v, want PROC_UNAVAIL", err)
	}
	for _, proc := range []uint32{nfs3.NFSPROC3_GETATTR, nfs3.NFSPROC3_READ, nfs3.NFSPROC3_LOOKUP, nfs3.NFSPROC3_READDIRPLUS} {
		err := e.nfs.Call(ctx, proc, rawArgs{0, 0, 0, 1}, nil)
		if !errors.As(err, &ae) || ae.Stat != sunrpc.GarbageArgs {
			t.Errorf("%s with bad arguments: %v, want GARBAGE_ARGS", v3ProcNames[proc], err)
		}
	}
	// Arguments after the NULL procedure, and after real ones.
	if err := e.nfs.Call(ctx, nfs3.NFSPROC3_NULL, rawArgs{0, 0, 0, 0}, nil); !errors.As(err, &ae) || ae.Stat != sunrpc.GarbageArgs {
		t.Errorf("NULL with arguments: %v", err)
	}
	args := nfs3.GETATTR3args{Object: nfs3.NfsFh3{Data: e.root}}
	var enc xdr.Encoder
	_ = args.MarshalXDR(&enc)
	err = e.nfs.Call(ctx, nfs3.NFSPROC3_GETATTR, rawArgs(append(enc.Bytes(), 0, 0, 0, 0)), nil)
	if !errors.As(err, &ae) || ae.Stat != sunrpc.GarbageArgs {
		t.Errorf("GETATTR with trailing bytes: %v", err)
	}
}

func TestV3StatsCountCalls(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	h := e.walk("hello.txt") // one LOOKUP
	for range 3 {
		if _, err := nfs3.Read(ctx, e.nfs, h, 0, 5); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = nfs3.Getattr(ctx, e.nfs, []byte{1}) // a failed call counts too
	calls := e.srv.Stats().Calls
	want := map[string]int{"mount:MNT": 1, "v3:LOOKUP": 1, "v3:READ": 3, "v3:GETATTR": 1}
	for k, v := range want {
		if calls[k] != v {
			t.Errorf("Calls[%q] = %d, want %d", k, calls[k], v)
		}
	}
	for _, k := range []string{"pmap:GETPORT", "v3:READDIRPLUS"} {
		if _, ok := calls[k]; ok {
			t.Errorf("Calls has an entry for %q that was never called", k)
		}
	}
}

func TestV3AndV4OnOneServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 0, v3TestFS(), &Options{V3: true})
	c3 := dialProgram(t, e.srv, nfs3.NFS_PROGRAM, nfs3.NFS_V3)
	if err := nfs3.Null(ctx, c3); err != nil {
		t.Fatal(err)
	}
	if r := e.do(opPutRoot(), opGetFH()); r.Status != 0 {
		t.Errorf("v4 on a V3 server: %v", r.statuses())
	}
}

func TestV3WithFragmentedReplies(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), &Options{MaxFragment: 24})
	pages, err := e.listing(e.walk("many"), true, 1<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(pageNames(pages)) != 250 {
		t.Errorf("%d names, want 250", len(pageNames(pages)))
	}
}

func TestV3ExportAtRoot(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), &Options{Export: "/"})
	a, err := nfs3.Getattr(ctx, e.nfs, e.root)
	if err != nil || a.Type != nfs3.NF3DIR {
		t.Fatalf("GETATTR of the root = %+v, %v", a, err)
	}
	if _, err := nfs3.Lookup(ctx, e.nfs, e.root, "hello.txt"); err != nil {
		t.Error(err)
	}
	r, err := nfs3.Lookup(ctx, e.nfs, e.root, "..")
	if err != nil || !bytes.Equal(r.Handle, e.root) {
		t.Errorf(".. of the root = %v, %v", r, err)
	}
}
