package smbtest

import (
	"bytes"
	"hash/fnv"
	"strings"
	"testing"
	"unicode/utf16"
)

// fnvID is the IndexNumber the server documents: FNV-1a of the
// share-relative slash path.
func fnvID(p string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(p))
	return h.Sum64()
}

func TestCreate(t *testing.T) {
	t.Parallel()
	ctx := func(name string, data []byte) []byte {
		// SMB2_CREATE_CONTEXT (2.2.13.2): name at 16, data 8-aligned.
		b := make([]byte, 16)
		le16.PutUint16(b[4:], 16)
		le16.PutUint16(b[6:], u16(len(name)))
		b = append(b, name...)
		for len(b)%8 != 0 {
			b = append(b, 0)
		}
		le16.PutUint16(b[10:], u16(len(b)))
		le16.PutUint32(b[12:], u32(len(data)))
		return append(b, data...)
	}
	tests := []struct {
		name  string
		req   createReq
		want  uint32
		attrs uint32
		size  uint64
	}{
		{name: "file", req: createReq{name: `dir\file.txt`}, attrs: attrArch, size: 5},
		{name: "directory", req: createReq{name: "dir", options: dirOpt}, attrs: attrDir},
		{name: "share root", req: createReq{name: ""}, attrs: attrDir},
		{name: "default stream", req: createReq{name: `dir\file.txt::$DATA`}, attrs: attrArch, size: 5},
		{name: "read attributes only", req: createReq{name: "big.bin", access: readAttrs}, attrs: attrArch, size: 70000},
		{name: "maximum allowed", req: createReq{name: "big.bin", access: 0x02000000}, attrs: attrArch, size: 70000},
		{name: "batch oplock asked", req: createReq{name: "big.bin", oplock: 9}, attrs: attrArch, size: 70000},
		{name: "lease asked", req: createReq{name: "big.bin", oplock: 0xff}, attrs: attrArch, size: 70000},
		{name: "with contexts", req: createReq{name: "dir", contexts: ctx("MxAc", nil)}, attrs: attrDir},
		{name: "symlink opened as reparse point", req: createReq{name: "link", options: reparseOpt}, attrs: attrReparse | attrDir},
		{name: "file symlink as reparse point", req: createReq{name: `dir\flink`, options: reparseOpt}, attrs: attrReparse},

		{name: "missing file", req: createReq{name: "nope"}, want: StatusObjectNameNotFound},
		{name: "missing directory", req: createReq{name: `nope\x`}, want: StatusObjectPathNotFound},
		{name: "file in path", req: createReq{name: `big.bin\x`}, want: StatusObjectPathNotFound},
		{name: "case differs", req: createReq{name: "DIR"}, want: StatusObjectNameNotFound},
		{name: "directory wanted", req: createReq{name: "big.bin", options: dirOpt}, want: StatusNotADirectory},
		{name: "file wanted", req: createReq{name: "dir", options: nonDirOpt}, want: StatusFileIsADirectory},
		{name: "leading backslash", req: createReq{name: `\dir`}, want: StatusInvalidParameter},
		{name: "dot", req: createReq{name: `dir\.`}, want: StatusObjectNameInvalid},
		{name: "dot dot", req: createReq{name: `dir\..\big.bin`}, want: StatusObjectNameInvalid},
		{name: "empty component", req: createReq{name: `dir\\file.txt`}, want: StatusObjectNameInvalid},
		{name: "wildcard", req: createReq{name: "*"}, want: StatusObjectNameInvalid},
		{name: "slash", req: createReq{name: "dir/file.txt"}, want: StatusObjectNameInvalid},
		{name: "long component", req: createReq{name: strings.Repeat("a", 256)}, want: StatusObjectNameInvalid},
		{name: "named stream", req: createReq{name: "big.bin:ads"}, want: StatusObjectNameNotFound},
		{name: "stream on a directory component", req: createReq{name: `dir::$DATA\file.txt`}, want: StatusObjectNameInvalid},
		{name: "odd name length", req: createReq{rawName: []byte{'a', 0, 'b'}}, want: StatusInvalidParameter},
		{name: "both directory options", req: createReq{name: "dir", options: dirOpt | nonDirOpt}, want: StatusInvalidParameter},
		{name: "directory overwrite", req: createReq{name: "dir", options: dirOpt, disposition: 4}, want: StatusInvalidParameter},
		{name: "bad disposition", req: createReq{name: "dir", disposition: 6}, want: StatusInvalidParameter},
		{name: "bad oplock", req: createReq{name: "dir", oplock: 2}, want: StatusInvalidParameter},
		{name: "open by file ID", req: createReq{name: "dir", options: 0x2000}, want: StatusNotSupported},
		{name: "bad create context", req: createReq{name: "dir", contexts: []byte{1, 2, 3}}, want: StatusInvalidParameter},
		{name: "write access", req: createReq{name: "big.bin", access: 0x40000000}, want: StatusAccessDenied},
		{name: "delete access", req: createReq{name: "big.bin", access: 0x00010000 | genRead}, want: StatusAccessDenied},
		{name: "no access", req: createReq{name: "big.bin", access: 0}, want: StatusAccessDenied},
		{name: "create", req: createReq{name: "new", disposition: 2}, want: StatusAccessDenied},
		{name: "open if", req: createReq{name: "big.bin", disposition: 3}, want: StatusAccessDenied},
		{name: "supersede", req: createReq{name: "big.bin", disposition: 0}, want: StatusAccessDenied},
		{name: "delete on close", req: createReq{name: "big.bin", options: 0x1000}, want: StatusAccessDenied},
		{name: "access before not-found", req: createReq{name: "nope", access: 0x2}, want: StatusAccessDenied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := openSession(t, Options{}, Dialect311)
			req := tc.req
			if req.access == 0 && !strings.Contains(tc.name, "no access") {
				req.access = genRead
			}
			if req.disposition == 0 && tc.name != "supersede" {
				req.disposition = dispOpen
			}
			r, fid := k.open(req)
			if r.status != tc.want {
				t.Fatalf("status %#x, want %#x", r.status, tc.want)
			}
			log := s.Requests()
			last := log[len(log)-1]
			if last.Command != CommandCreate || last.DesiredAccess != req.access || last.CreateDisposition != req.disposition ||
				last.CreateOptions != req.options || last.OplockLevel != req.oplock || last.ImpersonationLevel != 2 ||
				last.ShareAccess != 7 || last.TreeID != k.tid || last.SessionID != k.sid {
				t.Errorf("logged request %+v", last)
			}
			if req.rawName == nil && last.Name != req.name {
				t.Errorf("logged Name %q, want %q", last.Name, req.name)
			}
			if tc.want != 0 {
				if _, data := r.errData(t); len(data) != 0 {
					t.Errorf("ErrorData %x, want none", data)
				}
				return
			}
			b := r.body
			if b[2] != 0 || le16.Uint32(b[4:]) != 1 || le16.Uint32(b[80:]) != 0 || le16.Uint32(b[84:]) != 0 {
				t.Errorf("OplockLevel %d CreateAction %d contexts %d/%d, want 0, FILE_OPENED, none",
					b[2], le16.Uint32(b[4:]), le16.Uint32(b[80:]), le16.Uint32(b[84:]))
			}
			if got := le16.Uint32(b[56:]); got != tc.attrs {
				t.Errorf("FileAttributes %#x, want %#x", got, tc.attrs)
			}
			if eof, alloc := le16.Uint64(b[48:]), le16.Uint64(b[40:]); eof != tc.size || alloc != (tc.size+4095)/4096*4096 {
				t.Errorf("EndOfFile %d AllocationSize %d, want %d rounded up to 4096", eof, alloc, tc.size)
			}
			if fid == ([16]byte{}) || fid == allFF {
				t.Errorf("FileId %x", fid)
			}
			if req.contexts != nil && last.CreateContexts != 1 {
				t.Errorf("logged CreateContexts %d, want 1", last.CreateContexts)
			}
		})
	}
}

func TestCreateTimes(t *testing.T) {
	t.Parallel()
	for _, zero := range []bool{false, true} {
		_, k := openSession(t, Options{ZeroChangeTime: zero}, Dialect210)
		r, _ := k.open(createReq{name: `dir\file.txt`, access: genRead, disposition: dispOpen})
		want := fileTimeOf(testTime)
		for i, off := range []int{8, 16, 24, 32} {
			w := want
			if i == 3 && zero {
				w = 0
			}
			if got := le16.Uint64(r.body[off:]); got != w {
				t.Errorf("ZeroChangeTime %v: time %d = %d, want %d", zero, i, got, w)
			}
		}
	}
}

func TestCreateWithoutTree(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect311)
	k.tid = 99
	if r, _ := k.open(createReq{name: "dir", access: genRead, disposition: dispOpen}); r.status != StatusNetworkNameDeleted {
		t.Errorf("CREATE on an unknown tree = %#x, want NETWORK_NAME_DELETED", r.status)
	}
}

// symlinkErr decodes a Symbolic Link Error Response (2.2.2.2.1).
type symlinkErr struct {
	unparsed     uint16
	sub, pn      string
	flags        uint32
	tag, reparse uint32
}

func decodeSymlinkErr(t *testing.T, d []byte) symlinkErr {
	t.Helper()
	if len(d) < 28 {
		t.Fatalf("symlink error data %x", d)
	}
	if got := le16.Uint32(d); int(got) != len(d)-4 {
		t.Errorf("SymLinkLength %d, want %d", got, len(d)-4)
	}
	// ReparseDataLength is the PathBuffer size plus 12.
	if got := le16.Uint16(d[12:]); int(got) != len(d)-28+12 {
		t.Errorf("ReparseDataLength %d, want %d", got, len(d)-28+12)
	}
	buf := d[28:]
	str := func(off, n uint16) string {
		if int(off)+int(n) > len(buf) {
			t.Fatalf("name %d+%d outside %d-byte PathBuffer", off, n, len(buf))
		}
		var u []uint16
		for i := off; i < off+n; i += 2 {
			u = append(u, le16.Uint16(buf[i:]))
		}
		return string(utf16.Decode(u))
	}
	return symlinkErr{
		tag:      le16.Uint32(d[4:]),
		reparse:  le16.Uint32(d[8:]),
		unparsed: le16.Uint16(d[14:]),
		sub:      str(le16.Uint16(d[16:]), le16.Uint16(d[18:])),
		pn:       str(le16.Uint16(d[20:]), le16.Uint16(d[22:])),
		flags:    le16.Uint32(d[24:]),
	}
}

func TestCreateStoppedOnSymlink(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		path    string
		dialect uint16
		want    symlinkErr
	}{
		{name: "final relative link", path: "link", dialect: Dialect311,
			want: symlinkErr{sub: "dir", pn: "dir", flags: 1}},
		{name: "link in the middle", path: `link\file.txt`, dialect: Dialect311,
			want: symlinkErr{unparsed: 18, sub: "dir", pn: "dir", flags: 1}},
		{name: "link with stream suffix", path: `link\file.txt::$DATA`, dialect: Dialect302,
			want: symlinkErr{unparsed: 32, sub: "dir", pn: "dir", flags: 1}},
		{name: "nested file link", path: `dir\flink`, dialect: Dialect210,
			want: symlinkErr{sub: "file.txt", pn: "file.txt", flags: 1}},
		{name: "absolute target", path: `abs\x\y`, dialect: Dialect311,
			want: symlinkErr{unparsed: 8, sub: `\??\UNC\127.0.0.1\Data\dir\sub`, pn: `\\127.0.0.1\Data\dir\sub`}},
		{name: "target leaves the share", path: "up", dialect: Dialect311,
			want: symlinkErr{sub: `..\outside\x`, pn: `..\outside\x`, flags: 1}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, k := openSession(t, Options{}, tc.dialect)
			// Symbolic links are reported before access is checked.
			r, _ := k.open(createReq{name: tc.path, access: 0x40000000, disposition: dispOpen})
			if r.status != StatusStoppedOnSymlink {
				t.Fatalf("status %#x, want STOPPED_ON_SYMLINK", r.status)
			}
			n, data := r.errData(t)
			if tc.dialect == Dialect311 {
				// 2.2.2.1: one context, ErrorId 0, ErrorDataLength.
				if n != 1 || len(data) < 8 || le16.Uint32(data[4:]) != 0 || int(le16.Uint32(data)) != len(data)-8 {
					t.Fatalf("error context count %d data %x", n, data)
				}
				data = data[8:]
			} else if n != 0 {
				t.Fatalf("ErrorContextCount %d for dialect %#x", n, tc.dialect)
			}
			got := decodeSymlinkErr(t, data)
			tc.want.tag, tc.want.reparse = 0x4C4D5953, tagSymlink
			if got != tc.want {
				t.Errorf("symlink error %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestCloseFile(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect311)
	for _, tc := range []struct {
		name  string
		path  string
		flags uint16
		attrs uint32
		size  uint64
	}{
		{name: "plain", path: "big.bin"},
		{name: "postquery file", path: "big.bin", flags: 1, attrs: attrArch, size: 70000},
		{name: "postquery directory", path: "dir", flags: 1, attrs: attrDir},
	} {
		fid := k.mustOpen(tc.path, 0)
		r := k.do(CommandClose, closeBody(fid, tc.flags))
		if r.status != 0 || len(r.body) != 60 || le16.Uint16(r.body) != 60 {
			t.Fatalf("%s: CLOSE = %#x %x", tc.name, r.status, r.body)
		}
		if le16.Uint16(r.body[2:]) != tc.flags || le16.Uint32(r.body[56:]) != tc.attrs || le16.Uint64(r.body[48:]) != tc.size {
			t.Errorf("%s: CLOSE body %x", tc.name, r.body)
		}
		if tc.flags == 0 && !bytes.Equal(r.body[4:], make([]byte, 56)) {
			t.Errorf("%s: attributes without POSTQUERY_ATTRIB: %x", tc.name, r.body)
		}
		if tc.size != 0 && le16.Uint64(r.body[24:]) != fileTimeOf(testTime) {
			t.Errorf("%s: LastWriteTime %d", tc.name, le16.Uint64(r.body[24:]))
		}
		if r := k.do(CommandClose, closeBody(fid, 0)); r.status != StatusFileClosed {
			t.Errorf("%s: second CLOSE = %#x", tc.name, r.status)
		}
	}
	if r := k.do(CommandClose, []byte{24, 0}); r.status != StatusInvalidParameter {
		t.Errorf("short CLOSE = %#x", r.status)
	}
	fid := k.mustOpen("dir", 0)
	fid[0] ^= 1 // Persistent part wrong
	if r := k.do(CommandClose, closeBody(fid, 0)); r.status != StatusFileClosed {
		t.Errorf("CLOSE with a wrong Persistent FileId = %#x", r.status)
	}
}

func TestFileIDs(t *testing.T) {
	t.Parallel()
	for _, zero := range []bool{false, true} {
		_, k := openSession(t, Options{ZeroFileIDs: zero}, Dialect311)
		for _, p := range []string{"", "dir", `dir\file.txt`} {
			fid := k.mustOpen(p, 0)
			r := k.do(CommandQueryInfo, queryInfoBody(1, 6, fid, 8))
			want := fnvID(strings.ReplaceAll(p, `\`, "/"))
			if zero {
				want = 0
			}
			if r.status != 0 || le16.Uint64(r.body[8:]) != want {
				t.Errorf("ZeroFileIDs %v: IndexNumber of %q = %#x %x, want %#x", zero, p, r.status, r.body, want)
			}
		}
	}
}
