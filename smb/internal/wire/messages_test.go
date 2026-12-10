package wire

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// msgWith returns a response message: a header followed by body.
func msgWith(body ...[]byte) []byte {
	b := AppendHeader(nil, &Header{Flags: FlagServerToRedir})
	for _, p := range body {
		b = append(b, p...)
	}
	return b
}

func u16b(v uint16) []byte { return le.AppendUint16(nil, v) }
func u32b(v uint32) []byte { return le.AppendUint32(nil, v) }
func u64b(v uint64) []byte { return le.AppendUint64(nil, v) }

// requestBody appends a request with fn and returns the body after the
// header.
func requestBody(t *testing.T, fn func(b []byte, base int) ([]byte, error)) []byte {
	t.Helper()
	b := AppendHeader([]byte{9, 9}, &Header{})
	b, err := fn(b, 2)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return b[2+HeaderSize:]
}

func TestRequestLayouts(t *testing.T) {
	t.Parallel()
	id := FileID{Persistent: 0x1111, Volatile: 0x2222}
	tests := []struct {
		name string
		fn   func(b []byte, base int) ([]byte, error)
		want []byte
	}{
		{"session setup", func(b []byte, base int) ([]byte, error) {
			return AppendSessionSetupRequest(b, base, &SessionSetupRequest{SecurityMode: 1, Token: []byte{0xAA, 0xBB}})
		}, bytes.Join([][]byte{u16b(25), {0, 1}, u32b(0), u32b(0), u16b(88), u16b(2), u64b(0), {0xAA, 0xBB}}, nil)},
		{"tree connect", func(b []byte, base int) ([]byte, error) {
			return AppendTreeConnectRequest(b, base, `\\h\s`)
		}, bytes.Join([][]byte{u16b(9), u16b(0), u16b(72), u16b(10), {'\\', 0, '\\', 0, 'h', 0, '\\', 0, 's', 0}}, nil)},
		{"create root", func(b []byte, base int) ([]byte, error) {
			return AppendCreateRequest(b, base, &CreateRequest{DesiredAccess: 0x80, ShareAccess: 7, CreateDisposition: FileOpen})
		}, bytes.Join([][]byte{u16b(57), {0, 0}, u32b(2), u64b(0), u64b(0), u32b(0x80), u32b(0), u32b(7), u32b(1), u32b(0),
			u16b(120), u16b(0), u32b(0), u32b(0), {0}}, nil)},
		{"close", func(b []byte, base int) ([]byte, error) {
			return AppendCloseRequest(b, base, id, CloseFlagPostQueryAttrib)
		}, bytes.Join([][]byte{u16b(24), u16b(1), u32b(0), u64b(0x1111), u64b(0x2222)}, nil)},
		{"read", func(b []byte, base int) ([]byte, error) {
			return AppendReadRequest(b, base, &ReadRequest{FileID: id, Offset: 5, Length: 7, MinimumCount: 1})
		}, bytes.Join([][]byte{u16b(49), {0, 0}, u32b(7), u64b(5), u64b(0x1111), u64b(0x2222), u32b(1), u32b(0), u32b(0), u16b(0), u16b(0), {0}}, nil)},
		{"query directory", func(b []byte, base int) ([]byte, error) {
			return AppendQueryDirectoryRequest(b, base, &QueryDirectoryRequest{InfoClass: 0x25, Flags: QueryRestartScans, FileID: id, Pattern: "*", OutputBufferLength: 4096})
		}, bytes.Join([][]byte{u16b(33), {0x25, 1}, u32b(0), u64b(0x1111), u64b(0x2222), u16b(96), u16b(2), u32b(4096), {'*', 0}}, nil)},
		{"query info", func(b []byte, base int) ([]byte, error) {
			return AppendQueryInfoRequest(b, base, &QueryInfoRequest{InfoType: InfoFile, InfoClass: 6, OutputBufferLength: 8, FileID: RelatedFileID})
		}, bytes.Join([][]byte{u16b(41), {1, 6}, u32b(8), u16b(0), u16b(0), u32b(0), u32b(0), u32b(0), u64b(^uint64(0)), u64b(^uint64(0)), {0}}, nil)},
		{"echo", AppendEmpty4, []byte{4, 0, 0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := requestBody(t, tt.fn); !bytes.Equal(got, tt.want) {
				t.Errorf("body:\n got % x\nwant % x", got, tt.want)
			}
		})
	}
}

func TestRequestErrors(t *testing.T) {
	t.Parallel()
	hdr := AppendHeader(nil, &Header{})
	long := string(make([]rune, 40000))
	tests := []struct {
		name string
		fn   func() error
	}{
		{"empty token", func() error { _, err := AppendSessionSetupRequest(hdr, 0, &SessionSetupRequest{}); return err }},
		{"long name", func() error { _, err := AppendCreateRequest(hdr, 0, &CreateRequest{Name: long}); return err }},
		{"empty pattern", func() error {
			_, err := AppendQueryDirectoryRequest(hdr, 0, &QueryDirectoryRequest{})
			return err
		}},
		{"empty tree path", func() error { _, err := AppendTreeConnectRequest(hdr, 0, ""); return err }},
		{"body not after header", func() error { _, err := AppendReadRequest(hdr[:3], 0, &ReadRequest{}); return err }},
	}
	for _, tt := range tests {
		if tt.fn() == nil {
			t.Errorf("%s: no error", tt.name)
		}
	}
}

func TestResponses(t *testing.T) {
	t.Parallel()
	times := bytes.Join([][]byte{u64b(1), u64b(2), u64b(3), u64b(4), u64b(4096), u64b(10), u32b(AttrArchive)}, nil)

	ss, err := DecodeSessionSetupResponse(msgWith(u16b(9), u16b(SessionFlagIsNull), u16b(72), u16b(3), []byte{1, 2, 3}))
	if err != nil || ss.SessionFlags != SessionFlagIsNull || !bytes.Equal(ss.Token, []byte{1, 2, 3}) {
		t.Errorf("session setup = %+v, %v", ss, err)
	}
	tc, err := DecodeTreeConnectResponse(msgWith(u16b(16), []byte{1, 0}, u32b(ShareFlagDFS), u32b(0), u32b(0x1F01FF)))
	if err != nil || tc.ShareType != ShareTypeDisk || tc.ShareFlags != ShareFlagDFS || tc.MaximalAccess != 0x1F01FF {
		t.Errorf("tree connect = %+v, %v", tc, err)
	}
	cr, err := DecodeCreateResponse(msgWith(u16b(89), []byte{0, 0}, u32b(1), times, u32b(0), u64b(7), u64b(8), u32b(0), u32b(0)))
	if err != nil || cr.FileID != (FileID{7, 8}) || cr.EndOfFile != 10 || cr.ChangeTime != 4 || cr.Attributes != AttrArchive {
		t.Errorf("create = %+v, %v", cr, err)
	}
	cl, err := DecodeCloseResponse(msgWith(u16b(60), u16b(1), u32b(0), times))
	if err != nil || cl.EndOfFile != 10 || cl.Flags != 1 {
		t.Errorf("close = %+v, %v", cl, err)
	}
	data, err := DecodeReadResponse(msgWith(u16b(17), []byte{80, 0}, u32b(3), u32b(0), u32b(0), []byte{'a', 'b', 'c'}))
	if err != nil || string(data) != "abc" {
		t.Errorf("read = %q, %v", data, err)
	}
	out, err := DecodeQueryInfoResponse(msgWith(u16b(9), u16b(72), u32b(8), u64b(42)))
	if n, perr := ParseInternalInformation(out); err != nil || perr != nil || n != 42 {
		t.Errorf("query info = %d, %v, %v", n, err, perr)
	}
	if err := DecodeEmpty4(msgWith([]byte{4, 0, 0, 0})); err != nil {
		t.Errorf("echo: %v", err)
	}
}

func TestResponseErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		fn   func() error
		want error
	}{
		{"session token past end", func() error {
			_, err := DecodeSessionSetupResponse(msgWith(u16b(9), u16b(0), u16b(72), u16b(30)))
			return err
		}, ErrShort},
		{"session token in fixed part", func() error {
			_, err := DecodeSessionSetupResponse(msgWith(u16b(9), u16b(0), u16b(64), u16b(2), []byte{0, 0}))
			return err
		}, ErrMalformed},
		{"tree connect size", func() error { _, err := DecodeTreeConnectResponse(msgWith(u16b(9), make([]byte, 14))); return err }, ErrMalformed},
		{"create short", func() error { _, err := DecodeCreateResponse(msgWith(u16b(89), make([]byte, 40))); return err }, ErrShort},
		{"create negative size", func() error {
			_, err := DecodeCreateResponse(msgWith(u16b(89), make([]byte, 46), u64b(1<<63), make([]byte, 32)))
			return err
		}, ErrMalformed},
		{"read data past end", func() error {
			_, err := DecodeReadResponse(msgWith(u16b(17), []byte{80, 0}, u32b(1000), make([]byte, 8)))
			return err
		}, ErrShort},
		{"query offset huge", func() error {
			_, err := DecodeQueryInfoResponse(msgWith(u16b(9), u16b(0xFFFF), u32b(0xFFFFFFFF)))
			return err
		}, ErrShort},
		{"internal info short", func() error { _, err := ParseInternalInformation([]byte{1}); return err }, ErrShort},
		{"volume info short", func() error { _, err := ParseFsVolumeInformation(make([]byte, 10)); return err }, ErrShort},
		{"attribute tag short", func() error { _, _, err := ParseAttributeTagInformation(nil); return err }, ErrShort},
		{"echo size", func() error { return DecodeEmpty4(msgWith([]byte{9, 0, 0, 0})) }, ErrMalformed},
	}
	for _, tt := range tests {
		if err := tt.fn(); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		}
	}
	if s, err := ParseFsVolumeInformation(bytes.Join([][]byte{u64b(0), u32b(0xCAFE), make([]byte, 6)}, nil)); err != nil || s != 0xCAFE {
		t.Errorf("volume serial = %#x, %v", s, err)
	}
	if a, tag, err := ParseAttributeTagInformation(bytes.Join([][]byte{u32b(AttrReparsePoint), u32b(ReparseTagSymlink)}, nil)); err != nil ||
		a != AttrReparsePoint || tag != ReparseTagSymlink {
		t.Errorf("attribute tag = %#x %#x %v", a, tag, err)
	}
}

// dirEntry builds a FileIdBothDirectoryInformation entry by hand
// (MS-FSCC section 2.4.22).
func dirEntry(name string, attrs, ea uint32, size, id uint64, last bool) []byte {
	n := AppendUTF16(nil, name)
	b := u32b(0)
	b = append(b, u32b(0)...)              // FileIndex
	b = append(b, u64b(10)...)             // CreationTime
	b = append(b, u64b(20)...)             // LastAccessTime
	b = append(b, u64b(30)...)             // LastWriteTime
	b = append(b, u64b(40)...)             // ChangeTime
	b = append(b, u64b(size)...)           // EndOfFile
	b = append(b, u64b(4096)...)           // AllocationSize
	b = append(b, u32b(attrs)...)          // FileAttributes
	b = append(b, u32b(uint32(len(n)))...) //nolint:gosec // FileNameLength, small test data
	b = append(b, u32b(ea)...)             // EaSize or reparse tag
	b = append(b, 0, 0)                    // ShortNameLength, Reserved1
	b = append(b, make([]byte, 24)...)     // ShortName
	b = append(b, 0, 0)                    // Reserved2
	b = append(b, u64b(id)...)             // FileId
	b = append(b, n...)
	if !last {
		for len(b)%8 != 0 {
			b = append(b, 0)
		}
		le.PutUint32(b, uint32(len(b))) //nolint:gosec // small test data
	}
	return b
}

func TestParseDirectory(t *testing.T) {
	t.Parallel()
	buf := bytes.Join([][]byte{
		dirEntry(".", AttrDirectory, 0, 0, 1, false),
		dirEntry("song.flac", AttrArchive, 0, 12345, 77, false),
		dirEntry("link", AttrReparsePoint, ReparseTagSymlink, 4, 78, false),
		dirEntry("ünï", AttrDirectory, 0, 0, 79, true),
	}, nil)
	var got []DirEntry
	err := ParseDirectory(buf, func(e *DirEntry) { got = append(got, *e) }, nil)
	if err != nil {
		t.Fatalf("ParseDirectory: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d entries, want 4", len(got))
	}
	s := got[1]
	if s.Name != "song.flac" || s.EndOfFile != 12345 || s.AllocationSize != 4096 || s.LastWriteTime != 30 || s.ChangeTime != 40 || s.FileID != 77 || s.ReparseTag != 0 {
		t.Errorf("entry = %+v", s)
	}
	if got[2].ReparseTag != ReparseTagSymlink || got[3].Name != "ünï" {
		t.Errorf("link/unicode entries = %+v / %+v", got[2], got[3])
	}

	// An unpaired surrogate is skipped and reported.
	bad := dirEntry("x", 0, 0, 0, 0, true)
	copy(bad[104:], []byte{0x00, 0xD8})
	var bads int
	if err := ParseDirectory(bad, func(*DirEntry) { t.Error("bad name delivered") }, func(error) { bads++ }); err != nil || bads != 1 {
		t.Errorf("bad name: err %v, reported %d", err, bads)
	}
}

func TestParseDirectoryErrors(t *testing.T) {
	t.Parallel()
	one := dirEntry("a", 0, 0, 0, 0, true)
	mod := func(f func(b []byte)) []byte { b := bytes.Clone(one); f(b); return b }
	tests := []struct {
		name string
		buf  []byte
		want error
	}{
		{"empty", nil, ErrShort},
		{"truncated name", one[:len(one)-1], ErrShort},
		{"long name", mod(func(b []byte) { le.PutUint32(b[60:], 600) }), ErrTooMany},
		{"next inside entry", mod(func(b []byte) { le.PutUint32(b, 8) }), ErrMalformed},
		{"next unaligned", mod(func(b []byte) { le.PutUint32(b, 113) }), ErrMalformed},
		{"next past end", mod(func(b []byte) { le.PutUint32(b, 112) }), ErrShort},
		{"negative size", mod(func(b []byte) { le.PutUint64(b[40:], 1<<63) }), ErrMalformed},
		{"huge buffer", make([]byte, MaxDirectoryBuffer+1), ErrTooMany},
	}
	for _, tt := range tests {
		if err := ParseDirectory(tt.buf, func(*DirEntry) {}, nil); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		}
	}
}

func TestErrorResponse(t *testing.T) {
	t.Parallel()
	sub := AppendUTF16(nil, `..\music`)
	link := bytes.Join([][]byte{
		u32b(uint32(24 + 2*len(sub))), u32b(symlinkErrorTag), u32b(ReparseTagSymlink), //nolint:gosec // small test data
		u16b(uint16(12 + 2*len(sub))), u16b(10), //nolint:gosec // ReparseDataLength, UnparsedPathLength
		u16b(0), u16b(uint16(len(sub))), u16b(uint16(len(sub))), u16b(uint16(len(sub))), //nolint:gosec // small test data
		u32b(SymlinkFlagRelative), sub, sub,
	}, nil)

	// Pre-3.1.1: ErrorData is the structure itself.
	er, err := DecodeErrorResponse(msgWith(u16b(9), []byte{0, 0}, u32b(uint32(len(link))), link)) //nolint:gosec // small test data
	if err != nil {
		t.Fatalf("DecodeErrorResponse: %v", err)
	}
	sl, err := ParseSymlinkError(er.Data)
	if err != nil || sl.Substitute != `..\music` || !sl.Relative || sl.UnparsedPathLength != 10 {
		t.Errorf("symlink = %+v, %v", sl, err)
	}

	// 3.1.1: a share-redirect context first, then the default one.
	ctx := bytes.Join([][]byte{u32b(4), u32b(0x72645253), {1, 2, 3, 4}, {0, 0, 0, 0}, u32b(uint32(len(link))), u32b(0), link}, nil) //nolint:gosec // small test data
	er, err = DecodeErrorResponse(msgWith(u16b(9), []byte{2, 0}, u32b(uint32(len(ctx))), ctx))                                      //nolint:gosec // small test data
	if err != nil {
		t.Fatalf("DecodeErrorResponse with contexts: %v", err)
	}
	if sl, err := ParseSymlinkError(er.Data); err != nil || sl.Substitute != `..\music` {
		t.Errorf("symlink from context = %+v, %v", sl, err)
	}

	errTests := []struct {
		name string
		fn   func() error
		want error
	}{
		{"data past end", func() error { _, err := DecodeErrorResponse(msgWith(u16b(9), []byte{0, 0}, u32b(100))); return err }, ErrShort},
		{"too many contexts", func() error {
			_, err := DecodeErrorResponse(msgWith(u16b(9), []byte{200, 0}, u32b(0)))
			return err
		}, ErrTooMany},
		{"context past end", func() error {
			_, err := DecodeErrorResponse(msgWith(u16b(9), []byte{1, 0}, u32b(8), u32b(50), u32b(0)))
			return err
		}, ErrShort},
		{"symlink bad tag", func() error {
			b := bytes.Clone(link)
			b[4] = 0
			_, err := ParseSymlinkError(b)
			return err
		}, ErrMalformed},
		{"symlink length short", func() error { b := bytes.Clone(link); le.PutUint32(b, 10); _, err := ParseSymlinkError(b); return err }, ErrMalformed},
		{"symlink name past end", func() error {
			b := bytes.Clone(link)
			le.PutUint16(b[18:], 400)
			_, err := ParseSymlinkError(b)
			return err
		}, ErrShort},
		{"symlink odd name", func() error {
			b := bytes.Clone(link)
			le.PutUint16(b[18:], 3)
			_, err := ParseSymlinkError(b)
			return err
		}, ErrMalformed},
		{"symlink truncated", func() error { _, err := ParseSymlinkError(link[:20]); return err }, ErrShort},
	}
	for _, tt := range errTests {
		if err := tt.fn(); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		}
	}
	// A context list without a default context gives empty data.
	er, err = DecodeErrorResponse(msgWith(u16b(9), []byte{1, 0}, u32b(8), u32b(0), u32b(7)))
	if err != nil || er.Data != nil {
		t.Errorf("non-default context = %+v, %v", er, err)
	}
}

func TestFileTime(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ft   FileTime
		want time.Time
	}{
		{0, time.Time{}},
		{filetimeEpochDelta, time.Unix(0, 0).UTC()},
		{filetimeEpochDelta + 1, time.Unix(0, 100).UTC()},
		{133_000_000_000_000_000, time.Date(2022, 6, 18, 4, 26, 40, 0, time.UTC)},
		{1, time.Date(1601, 1, 1, 0, 0, 0, 100, time.UTC)},
	}
	for _, tt := range tests {
		if got := tt.ft.Time(); !got.Equal(tt.want) {
			t.Errorf("FileTime(%d).Time() = %v, want %v", tt.ft, got, tt.want)
		}
		if tt.ft != 0 && FileTimeOf(tt.want) != tt.ft {
			t.Errorf("FileTimeOf(%v) = %d, want %d", tt.want, FileTimeOf(tt.want), tt.ft)
		}
	}
	if FileTimeOf(time.Time{}) != 0 {
		t.Error("FileTimeOf(zero) != 0")
	}
	if got := FileTime(^uint64(0)).Time(); got.Year() < 30000 {
		t.Errorf("huge FILETIME = %v", got)
	}
}

func TestDecodeUTF16(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   []byte
		want string
		ok   bool
	}{
		{AppendUTF16(nil, "a😀b"), "a😀b", true},
		{[]byte{'a'}, "", false},
		{[]byte{0x00, 0xD8}, "", false},         // lone high surrogate
		{[]byte{0x00, 0xDC, 'a', 0}, "", false}, // lone low surrogate
		{[]byte{0x00, 0xD8, 'a', 0}, "", false}, // high followed by non-low
		{nil, "", true},
	}
	for _, tt := range tests {
		got, err := DecodeUTF16(tt.in)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("DecodeUTF16(% x) = %q, %v", tt.in, got, err)
		}
	}
}

func FuzzDirectoryInfo(f *testing.F) {
	f.Add(bytes.Join([][]byte{dirEntry(".", AttrDirectory, 0, 0, 1, false), dirEntry("x", AttrReparsePoint, ReparseTagSymlink, 1, 2, true)}, nil))
	f.Fuzz(func(t *testing.T, buf []byte) {
		n := 0
		_ = ParseDirectory(buf, func(e *DirEntry) {
			n++
			if len(e.Name) > 3*MaxNameBytes || e.EndOfFile < 0 {
				t.Fatalf("entry %+v escaped the limits", e)
			}
		}, nil)
		if n > len(buf)/dirEntryFixed+1 {
			t.Fatalf("%d entries from %d bytes", n, len(buf))
		}
	})
}

func FuzzResponse(f *testing.F) {
	f.Add(msgWith(u16b(9), []byte{0, 0}, u32b(4), []byte{1, 2, 3, 4}))
	f.Add(msgWith(u16b(89), make([]byte, 87)))
	f.Fuzz(func(_ *testing.T, msg []byte) {
		_, _ = DecodeSessionSetupResponse(msg)
		_, _ = DecodeTreeConnectResponse(msg)
		_, _ = DecodeCreateResponse(msg)
		_, _ = DecodeCloseResponse(msg)
		_, _ = DecodeReadResponse(msg)
		_, _ = DecodeQueryDirectoryResponse(msg)
		if er, err := DecodeErrorResponse(msg); err == nil {
			_, _ = ParseSymlinkError(er.Data)
		}
	})
}
