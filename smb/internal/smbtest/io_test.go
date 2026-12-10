package smbtest

import (
	"bytes"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"
	"unicode/utf16"
)

func TestRead(t *testing.T) {
	t.Parallel()
	big := testShare()["big.bin"].Data
	tests := []struct {
		name     string
		path     string
		options  uint32
		access   uint32
		off      uint64
		n        uint32
		minCount uint32
		charge   uint16
		want     uint32
		data     []byte
	}{
		{name: "whole small file", path: `dir\file.txt`, n: 100, data: []byte("hello")},
		{name: "middle", path: "big.bin", off: 1000, n: 10, data: big[1000:1010]},
		{name: "tail", path: "big.bin", off: 69990, n: 100, data: big[69990:]},
		{name: "64 KiB", path: "big.bin", n: 65536, data: big[:65536]},
		{name: "at EOF", path: "big.bin", off: 70000, n: 10, want: StatusEndOfFile},
		{name: "past EOF", path: "big.bin", off: 1 << 40, n: 10, want: StatusEndOfFile},
		{name: "zero length", path: "big.bin", n: 0, want: StatusEndOfFile},
		{name: "below MinimumCount", path: `dir\file.txt`, n: 100, minCount: 6, want: StatusEndOfFile},
		{name: "MinimumCount met", path: `dir\file.txt`, n: 100, minCount: 5, data: []byte("hello")},
		{name: "directory", path: "dir", n: 10, want: StatusInvalidDeviceRequest},
		{name: "over 64 KiB without multi-credit", path: "big.bin", n: 65537, want: StatusInvalidParameter},
		{name: "over MaxReadSize", path: "big.bin", n: 70000, charge: 2, want: StatusInvalidParameter},
		{name: "no read access", path: "big.bin", access: readAttrs, n: 10, want: StatusAccessDenied},
		{name: "symlink opened as itself", path: "link", options: reparseOpt, n: 10, want: StatusEndOfFile},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := openSession(t, Options{MaxReadSize: 65536}, Dialect311)
			access := tc.access
			if access == 0 {
				access = genRead
			}
			r, fid := k.open(createReq{name: tc.path, access: access, disposition: dispOpen, options: tc.options})
			if r.status != 0 {
				t.Fatalf("CREATE = %#x", r.status)
			}
			k.charge = tc.charge
			r = k.do(CommandRead, readBody(fid, tc.off, tc.n, tc.minCount))
			if r.status != tc.want {
				t.Fatalf("status %#x, want %#x", r.status, tc.want)
			}
			log := s.Requests()
			if last := log[len(log)-1]; last.Offset != tc.off || last.Length != tc.n {
				t.Errorf("logged Offset %d Length %d", last.Offset, last.Length)
			}
			if tc.want != 0 {
				return
			}
			// 2.2.20: DataOffset 0x50, DataLength, DataRemaining 0.
			b := r.body
			if le16.Uint16(b) != 17 || b[2] != 0x50 || int(le16.Uint32(b[4:])) != len(tc.data) || le16.Uint32(b[8:]) != 0 {
				t.Errorf("READ response fixed part %x", b[:16])
			}
			if !bytes.Equal(b[16:], tc.data) {
				t.Errorf("data %d bytes, want %d", len(b[16:]), len(tc.data))
			}
		})
	}
}

// TestReadMultiCredit uses a LARGE_MTU connection, where reads over 64 KiB
// need a matching CreditCharge (3.3.5.2.5).
func TestReadMultiCredit(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{Credits: 64, Shares: map[string]fs.FS{"data": testShare()}})
	k := &client{t: t, c: mustDial(t, s), dialect: Dialect300}
	r := parseResp(t, roundTrip(t, k.c, negReq{dialects: []uint16{Dialect300}, caps: CapLargeMTU}.build()))
	if r.status != 0 || r.caps&CapLargeMTU == 0 {
		t.Fatalf("negotiate = %#x caps %#x", r.status, r.caps)
	}
	k.mid = 1
	k.login()
	k.connect("data")
	fid := k.mustOpen("big.bin", 0)
	for _, tc := range []struct {
		charge uint16
		n      uint32
		want   uint32
	}{
		{charge: 0, n: 65536},
		{charge: 1, n: 65537, want: StatusInvalidParameter},
		{charge: 2, n: 70000},
		{charge: 3, n: 70000},
	} {
		k.charge = tc.charge
		if r := k.do(CommandRead, readBody(fid, 0, tc.n, 0)); r.status != tc.want {
			t.Errorf("READ %d bytes with CreditCharge %d = %#x, want %#x", tc.n, tc.charge, r.status, tc.want)
		}
	}
	// A charge the window does not cover disconnects (3.3.5.2.3).
	k.charge = 1000
	if _, err := k.c.Write(frame(k.msg(CommandRead, readBody(fid, 0, 10, 0)))); err != nil {
		t.Fatalf("Write: %v", err)
	}
	expectClosed(t, k.c)
}

func TestReadChannel(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect302)
	fid := k.mustOpen("big.bin", 0)
	b := readBody(fid, 0, 10, 0)
	le16.PutUint32(b[36:], 1) // SMB2_CHANNEL_RDMA_V1
	if r := k.do(CommandRead, b); r.status != StatusInvalidParameter {
		t.Errorf("READ over RDMA = %#x", r.status)
	}
	if r := k.do(CommandRead, readBody(allFF, 0, 10, 0)); r.status != StatusFileClosed {
		t.Errorf("READ of an unknown FileId = %#x", r.status)
	}
	if r := k.do(CommandRead, []byte{49, 0}); r.status != StatusInvalidParameter {
		t.Errorf("short READ = %#x", r.status)
	}
}

// reparseData decodes a symbolic link REPARSE_DATA_BUFFER ([MS-FSCC]
// 2.1.2.4).
func reparseData(t *testing.T, b []byte) (sub, printName string, flags uint32) {
	t.Helper()
	if len(b) < 20 || le16.Uint32(b) != tagSymlink || int(le16.Uint16(b[4:])) != len(b)-8 {
		t.Fatalf("reparse buffer %x", b)
	}
	buf := b[20:]
	str := func(off, n uint16) string {
		var u []uint16
		for i := off; i < off+n; i += 2 {
			u = append(u, le16.Uint16(buf[i:]))
		}
		return string(utf16.Decode(u))
	}
	return str(le16.Uint16(b[8:]), le16.Uint16(b[10:])), str(le16.Uint16(b[12:]), le16.Uint16(b[14:])), le16.Uint32(b[16:])
}

func TestIoctl(t *testing.T) {
	t.Parallel()
	s, k := openSession(t, Options{}, Dialect311)
	link := k.mustOpen("link", reparseOpt)
	abs := k.mustOpen("abs", reparseOpt)
	file := k.mustOpen("big.bin", 0)

	r := k.do(CommandIoctl, ioctlBody(0x000900A8, link, 1024, 1))
	if r.status != 0 {
		t.Fatalf("FSCTL_GET_REPARSE_POINT = %#x", r.status)
	}
	b := r.body
	if le16.Uint16(b) != 49 || le16.Uint32(b[4:]) != 0x000900A8 || [16]byte(b[8:24]) != link ||
		le16.Uint32(b[28:]) != 0 || le16.Uint32(b[32:]) != 112 || int(le16.Uint32(b[36:])) != len(b)-48 {
		t.Fatalf("IOCTL response fixed part %x", b[:48])
	}
	if sub, pn, flags := reparseData(t, b[48:]); sub != "dir" || pn != "dir" || flags != 1 {
		t.Errorf("link reparse data %q %q %d", sub, pn, flags)
	}
	r = k.do(CommandIoctl, ioctlBody(0x000900A8, abs, 1024, 1))
	if sub, pn, flags := reparseData(t, r.body[48:]); sub != `\??\UNC\127.0.0.1\Data\dir\sub` || pn != `\\127.0.0.1\Data\dir\sub` || flags != 0 {
		t.Errorf("absolute link reparse data %q %q %d", sub, pn, flags)
	}
	log := s.Requests()
	if last := log[len(log)-1]; last.CtlCode != 0x000900A8 {
		t.Errorf("logged CtlCode %#x", last.CtlCode)
	}

	// Partial and too-small buffers ([MS-FSCC] 2.3.28).
	r = k.do(CommandIoctl, ioctlBody(0x000900A8, link, 24, 1))
	if r.status != StatusBufferOverflow || le16.Uint32(r.body[36:]) != 24 {
		t.Errorf("24-byte buffer = %#x OutputCount %d", r.status, le16.Uint32(r.body[36:]))
	}
	r = k.do(CommandIoctl, ioctlBody(0x000900A8, link, 4, 1))
	if n, data := r.errData(t); r.status != StatusBufferTooSmall || n != 1 || len(data) != 12 || le16.Uint32(data[8:]) != 32 {
		t.Errorf("4-byte buffer = %#x contexts %d data %x", r.status, n, data)
	}

	for _, tc := range []struct {
		name  string
		ctl   uint32
		fid   [16]byte
		flags uint32
		want  uint32
	}{
		{name: "not a link", ctl: 0x000900A8, fid: file, flags: 1, want: StatusNotAReparsePoint},
		{name: "not an FSCTL", ctl: 0x000900A8, fid: link, flags: 0, want: StatusNotSupported},
		{name: "unknown FSCTL", ctl: 0x00090000, fid: link, flags: 1, want: StatusNotSupported},
		{name: "validate negotiate", ctl: 0x00140204, fid: allFF, flags: 1, want: StatusNotSupported},
		{name: "DFS referral", ctl: 0x00060194, fid: allFF, flags: 1, want: StatusNotSupported},
		{name: "validate negotiate on a file", ctl: 0x00140204, fid: file, flags: 1, want: StatusInvalidParameter},
		{name: "closed file", ctl: 0x000900A8, fid: allFF, flags: 1, want: StatusFileClosed},
	} {
		if r := k.do(CommandIoctl, ioctlBody(tc.ctl, tc.fid, 1024, tc.flags)); r.status != tc.want {
			t.Errorf("%s: status %#x, want %#x", tc.name, r.status, tc.want)
		}
	}
	big := ioctlBody(0x000900A8, link, 1<<21, 1)
	if r := k.do(CommandIoctl, big); r.status != StatusInvalidParameter {
		t.Errorf("MaxOutputResponse over MaxTransactSize = %#x", r.status)
	}
	in := ioctlBody(0x000900A8, link, 1024, 1)
	le16.PutUint32(in[28:], 64) // InputCount past the message
	if r := k.do(CommandIoctl, in); r.status != StatusInvalidParameter {
		t.Errorf("input buffer out of bounds = %#x", r.status)
	}
}

// dirEntry is a decoded directory entry.
type dirEnt struct {
	name  string
	attrs uint32
	size  uint64
	ea    uint32
	id    uint64
}

// parseDir decodes a QUERY_DIRECTORY response buffer of class.
func parseDir(t *testing.T, r resp, class byte) []dirEnt {
	t.Helper()
	if le16.Uint16(r.body) != 9 || le16.Uint16(r.body[2:]) != 72 || int(le16.Uint32(r.body[4:])) != len(r.body)-8 {
		t.Fatalf("QUERY_DIRECTORY response fixed part %x", r.body[:8])
	}
	nameAt := map[byte]int{1: 64, 2: 68, 3: 94, 12: 12, 0x25: 104, 0x26: 80}[class]
	buf := r.body[8:]
	var out []dirEnt
	for {
		var e dirEnt
		var nl int
		if class == 12 {
			nl = int(le16.Uint32(buf[8:]))
		} else {
			nl = int(le16.Uint32(buf[60:]))
			e.size = le16.Uint64(buf[40:])
			e.attrs = le16.Uint32(buf[56:])
		}
		var u []uint16
		for i := 0; i < nl; i += 2 {
			u = append(u, le16.Uint16(buf[nameAt+i:]))
		}
		e.name = string(utf16.Decode(u))
		switch class {
		case 2, 3, 0x25, 0x26:
			e.ea = le16.Uint32(buf[64:])
		}
		switch class {
		case 0x25:
			e.id = le16.Uint64(buf[96:])
		case 0x26:
			e.id = le16.Uint64(buf[72:])
		}
		out = append(out, e)
		next := int(le16.Uint32(buf))
		if next == 0 {
			if nameAt+nl != len(buf) {
				t.Errorf("last entry ends at %d of %d", nameAt+nl, len(buf))
			}
			return out
		}
		if next%8 != 0 || next < nameAt+nl {
			t.Fatalf("NextEntryOffset %d for a %d-byte entry", next, nameAt+nl)
		}
		buf = buf[next:]
	}
}

func names(es []dirEnt) []string {
	var n []string
	for _, e := range es {
		n = append(n, e.name)
	}
	return n
}

func TestQueryDirectoryClasses(t *testing.T) {
	t.Parallel()
	for _, class := range []byte{1, 2, 3, 12, 0x25, 0x26} {
		_, k := openSession(t, Options{}, Dialect311)
		fid := k.mustOpen("", dirOpt)
		r := k.do(CommandQueryDirectory, queryDirBody(class, 0, fid, "*", 65536))
		if r.status != 0 {
			t.Fatalf("class %#x: status %#x", class, r.status)
		}
		es := parseDir(t, r, class)
		want := []string{".", "..", "abs", "big.bin", "dir", "link", "list", "up"}
		if got := names(es); !slices.Equal(got, want) {
			t.Fatalf("class %#x: names %q, want %q", class, got, want)
		}
		if class == 12 {
			continue
		}
		byName := map[string]dirEnt{}
		for _, e := range es {
			byName[e.name] = e
		}
		if e := byName["big.bin"]; e.attrs != attrArch || e.size != 70000 {
			t.Errorf("class %#x: big.bin %+v", class, e)
		}
		if e := byName["link"]; e.attrs != attrReparse|attrDir {
			t.Errorf("class %#x: link attributes %#x", class, e.attrs)
		}
		if e := byName["abs"]; class != 1 && e.ea != tagSymlink {
			t.Errorf("class %#x: link EaSize %#x, want the reparse tag", class, e.ea)
		}
		if e := byName["dir"]; (class == 0x25 || class == 0x26) && e.id != fnvID("dir") {
			t.Errorf("class %#x: dir FileId %#x, want %#x", class, e.id, fnvID("dir"))
		}
		if e := byName[".."]; e.attrs != attrDir {
			t.Errorf("class %#x: .. attributes %#x", class, e.attrs)
		}
	}
}

func TestQueryDirectoryPaging(t *testing.T) {
	t.Parallel()
	all := []string{".", "..", "a", "b", "c", "d", "e"}
	tests := []struct {
		name    string
		batch   int
		flags   byte
		outLen  uint32
		pattern string
		pages   [][]string
		end     uint32
	}{
		{name: "one page", outLen: 65536, pages: [][]string{all}},
		{name: "DirBatch", batch: 3, outLen: 65536, pages: [][]string{all[:3], all[3:6], all[6:]}},
		{name: "single entry", flags: 2, outLen: 65536, pages: [][]string{{"."}, {".."}, {"a"}, {"b"}, {"c"}, {"d"}, {"e"}}},
		// FileNamesInformation: 12 + 2 bytes for "a", padded to 16.
		{name: "small buffer", outLen: 40, pages: [][]string{{".", ".."}, {"a", "b"}, {"c", "d"}, {"e"}}},
		{name: "pattern", pattern: "?", outLen: 65536, pages: [][]string{{".", "a", "b", "c", "d", "e"}}},
		{name: "pattern star", pattern: "*.", outLen: 65536, pages: [][]string{{".", ".."}}},
		{name: "no match", pattern: "zz*", outLen: 65536, end: StatusNoSuchFile},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := openSession(t, Options{DirBatch: tc.batch}, Dialect311)
			fid := k.mustOpen("list", dirOpt)
			for i, want := range tc.pages {
				r := k.do(CommandQueryDirectory, queryDirBody(12, tc.flags, fid, tc.pattern, tc.outLen))
				if r.status != 0 {
					t.Fatalf("page %d: status %#x", i, r.status)
				}
				if got := names(parseDir(t, r, 12)); !slices.Equal(got, want) {
					t.Fatalf("page %d: %q, want %q", i, got, want)
				}
			}
			end := tc.end
			if end == 0 {
				end = StatusNoMoreFiles
			}
			if r := k.do(CommandQueryDirectory, queryDirBody(12, tc.flags, fid, tc.pattern, tc.outLen)); r.status != end {
				t.Errorf("after the last page: %#x, want %#x", r.status, end)
			}
			if r := k.do(CommandQueryDirectory, queryDirBody(12, 0, fid, "", tc.outLen)); r.status != StatusNoMoreFiles {
				t.Errorf("again: %#x, want NO_MORE_FILES", r.status)
			}
			// RESTART_SCANS starts over with a new pattern.
			r := k.do(CommandQueryDirectory, queryDirBody(12, 1, fid, "c", 65536))
			if r.status != 0 || !slices.Equal(names(parseDir(t, r, 12)), []string{"c"}) {
				t.Errorf("restart: %#x", r.status)
			}
			log := s.Requests()
			if last := log[len(log)-1]; last.Pattern != "c" || last.Flags != 1 || last.InfoClass != 12 {
				t.Errorf("logged Pattern %q Flags %d InfoClass %d", last.Pattern, last.Flags, last.InfoClass)
			}
		})
	}
}

func TestQueryDirectoryErrors(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect311)
	dir := k.mustOpen("list", dirOpt)
	file := k.mustOpen("big.bin", 0)
	_, noList := k.open(createReq{name: "list", access: readAttrs, disposition: dispOpen})
	for _, tc := range []struct {
		name    string
		class   byte
		flags   byte
		fid     [16]byte
		pattern string
		outLen  uint32
		want    uint32
	}{
		{name: "fixed part does not fit", class: 0x25, fid: dir, outLen: 100, want: StatusInfoLengthMismatch},
		{name: "unsupported class", class: 0x3C, fid: dir, outLen: 1024, want: StatusNotSupported},
		{name: "unknown class", class: 0x77, fid: dir, outLen: 1024, want: StatusInvalidInfoClass},
		{name: "file handle", class: 1, fid: file, outLen: 1024, want: StatusInvalidParameter},
		{name: "file handle reopen", class: 1, flags: 0x10, fid: file, outLen: 1024, want: StatusNotSupported},
		{name: "DOS wildcard", class: 1, flags: 1, fid: dir, pattern: "<", outLen: 1024, want: StatusNotSupported},
		{name: "over MaxTransactSize", class: 1, fid: dir, outLen: 1<<20 + 1, want: StatusInvalidParameter},
		{name: "no list access", class: 1, fid: noList, outLen: 1024, want: StatusAccessDenied},
		{name: "closed", class: 1, fid: allFF, outLen: 1024, want: StatusFileClosed},
	} {
		if r := k.do(CommandQueryDirectory, queryDirBody(tc.class, tc.flags, tc.fid, tc.pattern, tc.outLen)); r.status != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, r.status, tc.want)
		}
	}
	// The first entry's name does not fit: what fits, BUFFER_OVERFLOW, and
	// the entry is returned again with a larger buffer.
	r := k.do(CommandQueryDirectory, queryDirBody(0x25, 0, dir, "", 104))
	if r.status != StatusBufferOverflow || le16.Uint32(r.body[4:]) != 104 {
		t.Fatalf("104-byte buffer = %#x length %d", r.status, le16.Uint32(r.body[4:]))
	}
	r = k.do(CommandQueryDirectory, queryDirBody(0x25, 2, dir, "", 1024))
	if r.status != 0 || !slices.Equal(names(parseDir(t, r, 0x25)), []string{"."}) {
		t.Errorf("after overflow: %#x", r.status)
	}
}

func TestQueryInfoFile(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect311)
	file := k.mustOpen("big.bin", 0)
	dir := k.mustOpen("dir", 0)
	ft := le16.AppendUint64(nil, fileTimeOf(testTime))
	times := bytes.Repeat(ft, 4)
	u64 := func(v uint64) []byte { return le16.AppendUint64(nil, v) }
	u32b := func(v uint32) []byte { return le16.AppendUint32(nil, v) }
	cat := func(p ...[]byte) []byte { return bytes.Join(p, nil) }
	// GENERIC_READ (2.2.13.1.1) without FILE_EXECUTE.
	const granted = 0x00120089
	tests := []struct {
		name  string
		fid   [16]byte
		class byte
		want  []byte
	}{
		{name: "basic", fid: file, class: 4, want: cat(times, u32b(attrArch), u32b(0))},
		{name: "standard", fid: file, class: 5, want: cat(u64(73728), u64(70000), u32b(1), []byte{0, 0, 0, 0})},
		{name: "standard directory", fid: dir, class: 5, want: cat(u64(0), u64(0), u32b(1), []byte{0, 1, 0, 0})},
		{name: "internal", fid: file, class: 6, want: u64(fnvID("big.bin"))},
		{name: "ea", fid: file, class: 7, want: u32b(0)},
		{name: "access", fid: file, class: 8, want: u32b(granted)},
		{name: "position", fid: file, class: 14, want: u64(0)},
		{name: "mode", fid: file, class: 16, want: u32b(0)},
		{name: "alignment", fid: file, class: 17, want: u32b(0)},
		{name: "network open", fid: file, class: 34, want: cat(times, u64(73728), u64(70000), u32b(attrArch), u32b(0))},
		{name: "attribute tag", fid: dir, class: 35, want: cat(u32b(attrDir), u32b(0))},
		{name: "all", fid: file, class: 18, want: cat(times, u32b(attrArch), u32b(0),
			u64(73728), u64(70000), u32b(1), []byte{0, 0, 0, 0},
			u64(fnvID("big.bin")), u32b(0), u32b(granted), u64(0), u32b(0), u32b(0), u32b(0))},
	}
	for _, tc := range tests {
		r := k.do(CommandQueryInfo, queryInfoBody(1, tc.class, tc.fid, 4096))
		if r.status != 0 {
			t.Errorf("%s: status %#x", tc.name, r.status)
			continue
		}
		if le16.Uint16(r.body) != 9 || le16.Uint16(r.body[2:]) != 72 || !bytes.Equal(r.body[8:], tc.want) {
			t.Errorf("%s: body %x, want data %x", tc.name, r.body, tc.want)
		}
		// One byte short of the fixed part.
		r = k.do(CommandQueryInfo, queryInfoBody(1, tc.class, tc.fid, u32(len(tc.want)-1)))
		if r.status != StatusInfoLengthMismatch {
			t.Errorf("%s: short buffer = %#x, want INFO_LENGTH_MISMATCH", tc.name, r.status)
		}
		// 3.1.1: an empty error context (3.3.5.20.1).
		if n, data := r.errData(t); n != 1 || !bytes.Equal(data, make([]byte, 8)) {
			t.Errorf("%s: short buffer error contexts %d data %x", tc.name, n, data)
		}
	}
}

func TestQueryInfoFileSystem(t *testing.T) {
	t.Parallel()
	shares := map[string]fs.FS{"Data": fstest.MapFS{}, "AVeryLongShareNameOfMoreThan32Characters": fstest.MapFS{}}
	s, k := openSession(t, Options{Shares: shares, VolumeSerial: 0xCAFE}, Dialect210)
	root := k.mustOpen("", 0)
	label := func(s string) []byte {
		var b []byte
		for _, c := range utf16.Encode([]rune(s)) {
			b = le16.AppendUint16(b, c)
		}
		return b
	}
	vol := append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0xFE, 0xCA, 0, 0, 8, 0, 0, 0, 0, 0}, label("Data")...)
	attr := append([]byte{0x87, 0, 0x08, 0, 255, 0, 0, 0, 8, 0, 0, 0}, label("NTFS")...)
	size := le16.AppendUint64(nil, 1<<20)
	size = append(size, make([]byte, 8)...)
	size = le16.AppendUint32(le16.AppendUint32(size, 8), 512)
	full := le16.AppendUint64(nil, 1<<20)
	full = append(full, make([]byte, 16)...)
	full = le16.AppendUint32(le16.AppendUint32(full, 8), 512)
	for _, tc := range []struct {
		name   string
		class  byte
		outLen uint32
		status uint32
		want   []byte
	}{
		{name: "volume", class: 1, outLen: 1024, want: vol},
		{name: "volume label cut", class: 1, outLen: 20, status: StatusBufferOverflow, want: vol[:20]},
		{name: "volume too small", class: 1, outLen: 17, status: StatusInfoLengthMismatch},
		{name: "size", class: 3, outLen: 1024, want: size},
		{name: "attribute", class: 5, outLen: 1024, want: attr},
		{name: "full size", class: 7, outLen: 1024, want: full},
		{name: "device", class: 4, outLen: 1024, status: StatusNotSupported},
		{name: "unknown", class: 99, outLen: 1024, status: StatusInvalidInfoClass},
	} {
		r := k.do(CommandQueryInfo, queryInfoBody(2, tc.class, root, tc.outLen))
		if r.status != tc.status {
			t.Errorf("%s: status %#x, want %#x", tc.name, r.status, tc.status)
			continue
		}
		if tc.want != nil && !bytes.Equal(r.body[8:], tc.want) {
			t.Errorf("%s: data %x, want %x", tc.name, r.body[8:], tc.want)
		}
	}
	log := s.Requests()
	if last := log[len(log)-1]; last.InfoType != 2 || last.InfoClass != 99 {
		t.Errorf("logged InfoType %d InfoClass %d", last.InfoType, last.InfoClass)
	}

	k.connect("averylongsharenameofmorethan32characters")
	root = k.mustOpen("", 0)
	r := k.do(CommandQueryInfo, queryInfoBody(2, 1, root, 1024))
	if r.status != 0 || le16.Uint32(r.body[8+12:]) != 64 {
		t.Errorf("long label length %d, want 64 (32 characters)", le16.Uint32(r.body[8+12:]))
	}
}

func TestQueryInfoErrors(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect311)
	file := k.mustOpen("big.bin", 0)
	_, noAttr := k.open(createReq{name: "big.bin", access: 0x1, disposition: dispOpen})
	for _, tc := range []struct {
		name     string
		infoType byte
		class    byte
		fid      [16]byte
		outLen   uint32
		want     uint32
	}{
		{name: "security", infoType: 3, fid: file, outLen: 1024, want: StatusNotSupported},
		{name: "quota", infoType: 4, fid: file, outLen: 1024, want: StatusNotSupported},
		{name: "bad type", infoType: 9, fid: file, outLen: 1024, want: StatusInvalidParameter},
		{name: "unbuilt class", infoType: 1, class: 22, fid: file, outLen: 1024, want: StatusNotSupported},
		{name: "unknown class", infoType: 1, class: 200, fid: file, outLen: 1024, want: StatusInvalidInfoClass},
		{name: "basic without READ_ATTRIBUTES", infoType: 1, class: 4, fid: noAttr, outLen: 1024, want: StatusAccessDenied},
		{name: "standard without READ_ATTRIBUTES", infoType: 1, class: 5, fid: noAttr, outLen: 1024},
		{name: "over MaxTransactSize", infoType: 1, class: 5, fid: file, outLen: 1<<20 + 1, want: StatusInvalidParameter},
		{name: "closed", infoType: 1, class: 5, fid: allFF, outLen: 1024, want: StatusFileClosed},
	} {
		if r := k.do(CommandQueryInfo, queryInfoBody(tc.infoType, tc.class, tc.fid, tc.outLen)); r.status != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, r.status, tc.want)
		}
	}
}
