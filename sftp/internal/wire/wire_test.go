package wire

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// fullAttrs has every flag set.
func fullAttrs() Attrs {
	return Attrs{
		Flags: AttrSize | AttrUIDGID | AttrPermissions | AttrACModTime | AttrExtended,
		Size:  0x0102030405060708, UID: 1000, GID: 100, Perm: ModeRegular | 0o644,
		ATime: 10, MTime: 20,
		Extended: []Extension{{Name: "x@y", Data: "z"}},
	}
}

func TestGolden(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		msg  Message
		hex  string
	}{
		{"init v3", &Init{Version: 3}, "00000005 01 00000003"},
		{
			"version with extension",
			&VersionReply{Version: 3, Extensions: []Extension{{Name: "a@b", Data: "1"}}},
			"00000011 02 00000003 00000003 614062 00000001 31",
		},
		{
			"open read",
			&Open{Header: Header{ID: 1}, Path: "/a", Flags: FlagRead},
			"00000013 03 00000001 00000002 2f61 00000001 00000000",
		},
		{
			"close",
			&Close{Header: Header{ID: 7}, Handle: "h"},
			"0000000a 04 00000007 00000001 68",
		},
		{
			"read",
			&Read{Header: Header{ID: 2}, Handle: "h", Offset: 0x100, Len: 0x8000},
			"00000016 05 00000002 00000001 68 0000000000000100 00008000",
		},
		{
			"lstat",
			&PathRequest{Header: Header{ID: 3}, Kind: TypeLStat, Path: "x"},
			"0000000a 07 00000003 00000001 78",
		},
		{
			"fstat",
			&HandleRequest{Header: Header{ID: 4}, Kind: TypeFStat, Handle: "h"},
			"0000000a 08 00000004 00000001 68",
		},
		{
			"opendir",
			&PathRequest{Header: Header{ID: 5}, Kind: TypeOpenDir, Path: "/"},
			"0000000a 0b 00000005 00000001 2f",
		},
		{
			"readdir",
			&HandleRequest{Header: Header{ID: 6}, Kind: TypeReadDir, Handle: "d"},
			"0000000a 0c 00000006 00000001 64",
		},
		{
			"realpath",
			&PathRequest{Header: Header{ID: 8}, Kind: TypeRealPath, Path: "."},
			"0000000a 10 00000008 00000001 2e",
		},
		{
			"stat",
			&PathRequest{Header: Header{ID: 9}, Kind: TypeStat, Path: "x"},
			"0000000a 11 00000009 00000001 78",
		},
		{
			"readlink",
			&PathRequest{Header: Header{ID: 10}, Kind: TypeReadLink, Path: "l"},
			"0000000a 13 0000000a 00000001 6c",
		},
		{
			"extended limits",
			&Extended{Header: Header{ID: 11}, Name: ExtLimits},
			"0000001b c8 0000000b 00000012 6c696d697473406f70656e7373682e636f6d",
		},
		{
			"status eof",
			&StatusReply{Header: Header{ID: 1}, Code: StatusEOF, Message: "EOF", Lang: "en"},
			"00000016 65 00000001 00000001 00000003 454f46 00000002 656e",
		},
		{
			"handle",
			&HandleReply{Header: Header{ID: 1}, Handle: "abc"},
			"0000000c 66 00000001 00000003 616263",
		},
		{
			"data",
			&Data{Header: Header{ID: 1}, Data: []byte("hi")},
			"0000000b 67 00000001 00000002 6869",
		},
		{
			"attrs size and times",
			&AttrsReply{Header: Header{ID: 1}, Attrs: Attrs{Flags: AttrSize | AttrACModTime, Size: 5, ATime: 1, MTime: 2}},
			"00000019 69 00000001 00000009 0000000000000005 00000001 00000002",
		},
		{
			"name one entry",
			&NameReply{Header: Header{ID: 1}, Entries: []NameEntry{{Filename: "f", Longname: "l", Attrs: Attrs{Flags: AttrPermissions, Perm: 0o644}}}},
			"0000001b 68 00000001 00000001 00000001 66 00000001 6c 00000004 000001a4",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := unhex(t, tc.hex)
			got, err := Marshal(nil, tc.msg, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("Marshal:\n got %x\nwant %x", got, want)
			}
			typ, payload, err := ParseFrame(want, 0)
			if err != nil {
				t.Fatal(err)
			}
			if typ != tc.msg.Type() {
				t.Fatalf("type %v, want %v", typ, tc.msg.Type())
			}
			back, err := Unmarshal(typ, payload, Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(back, tc.msg) {
				t.Fatalf("round trip:\n got %#v\nwant %#v", back, tc.msg)
			}
		})
	}
}

func TestGoldenAttrs(t *testing.T) {
	t.Parallel()
	a := fullAttrs()
	e := NewEncoder(nil)
	e.Attrs(&a)
	want := unhex(t, `8000000f
		0102030405060708 000003e8 00000064 000081a4 0000000a 00000014
		00000001 00000003 784079 00000001 7a`)
	// 0x8000000f is the flag word; the hex above was split for reading.
	want = append(unhex(t, "8000000f"), want[4:]...)
	if !bytes.Equal(e.Bytes(), want) {
		t.Fatalf("got %x\nwant %x", e.Bytes(), want)
	}
	d := NewDecoder(want, Limits{})
	back := d.Attrs()
	if err := d.Finish(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, a) {
		t.Fatalf("got %#v want %#v", back, a)
	}
}

func TestAttrsPredicates(t *testing.T) {
	t.Parallel()
	a := Attrs{Flags: AttrSize | AttrUIDGID | AttrPermissions | AttrACModTime, Perm: ModeDir | 0o755}
	if !a.HasSize() || !a.HasOwner() || !a.HasPerm() || !a.HasTimes() || !a.IsDir() || a.IsSymlink() {
		t.Fatalf("predicates wrong for %#v", a)
	}
	l := Attrs{Flags: AttrPermissions, Perm: ModeSymlink | 0o777}
	if !l.IsSymlink() || l.IsDir() {
		t.Fatal("symlink predicates wrong")
	}
	var none Attrs
	if none.IsDir() || none.IsSymlink() || none.HasSize() {
		t.Fatal("empty attrs should have nothing")
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	msgs := []Message{
		&Init{Version: 3, Extensions: []Extension{{"a@b", "1"}, {"c@d", ""}}},
		&VersionReply{Version: 3},
		&Open{Header: Header{ID: 1 << 31}, Path: "/música/ü.flac", Flags: FlagRead, Attrs: fullAttrs()},
		&Close{Header: Header{ID: 1}, Handle: strings.Repeat("h", MaxHandleLen)},
		&Read{Header: Header{ID: 1}, Handle: "h", Offset: 1<<63 + 5, Len: 1 << 20},
		&Data{Header: Header{ID: 9}, Data: bytes.Repeat([]byte{0xff, 0}, 1000)},
		&Data{Header: Header{ID: 9}, Data: []byte{}},
		&Extended{Header: Header{ID: 2}, Name: "x@y", Data: []byte{1, 2, 3}},
		&ExtendedReply{Header: Header{ID: 2}, Data: ServerLimits{1, 2, 3, 4}.AppendTo(nil)},
		&StatusReply{Header: Header{ID: 2}, Code: StatusOpUnsupported, Message: "no", Lang: ""},
		&NameReply{Header: Header{ID: 3}},
		&NameReply{Header: Header{ID: 3}, Entries: []NameEntry{
			{Filename: "a", Longname: "-rw-r--r-- 1 a b 1 Jan 1 a", Attrs: fullAttrs()},
			{Filename: "b"},
		}},
		&AttrsReply{Header: Header{ID: 4}},
	}
	for _, m := range msgs {
		t.Run(m.Type().String(), func(t *testing.T) {
			t.Parallel()
			b, err := Marshal([]byte("prefix"), m, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(b, []byte("prefix")) {
				t.Fatal("Marshal must append")
			}
			typ, p, err := ParseFrame(b[len("prefix"):], 0)
			if err != nil {
				t.Fatal(err)
			}
			back, err := Unmarshal(typ, p, Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(back, m) {
				t.Fatalf("got %#v want %#v", back, m)
			}
		})
	}
}

func TestStatusLenient(t *testing.T) {
	t.Parallel()
	// Some servers omit the message and language strings.
	for name, hexs := range map[string]string{
		"code only":       "00000001 00000002",
		"message no lang": "00000001 00000002 00000001 78",
	} {
		m, err := Unmarshal(TypeStatus, unhex(t, hexs), Limits{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s := m.(*StatusReply); s.Code != StatusNoSuchFile || s.ID != 1 {
			t.Fatalf("%s: %#v", name, s)
		}
	}
}

func TestMalformed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		typ  Type
		hex  string
		lim  Limits
		want error
	}{
		{"empty open", TypeOpen, "", Limits{}, ErrShort},
		{"truncated id", TypeRead, "000000", Limits{}, ErrShort},
		{"string longer than data", TypeStat, "00000001 00000009 6162", Limits{}, ErrShort},
		{"string over limit", TypeStat, "00000001 00000005 6162636465", Limits{MaxString: 4}, ErrTooLong},
		{"huge string length", TypeStat, "00000001 ffffffff", Limits{}, ErrTooLong},
		{"handle over 256", TypeClose, "00000001 00000101 " + strings.Repeat("00", 257), Limits{}, ErrTooLong},
		{"trailing bytes", TypeClose, "00000001 00000001 68 00", Limits{}, ErrTrailing},
		{"unknown attr flag", TypeAttrs, "00000001 00000010", Limits{}, ErrBadAttrs},
		{"attrs truncated size", TypeAttrs, "00000001 00000001 0000", Limits{}, ErrShort},
		{"attrs ext count huge", TypeAttrs, "00000001 80000000 ffffffff", Limits{}, ErrTooLong},
		{"attrs ext count over data", TypeAttrs, "00000001 80000000 00000003 00000000", Limits{}, ErrShort},
		{"attrs ext over limit", TypeAttrs, "00000001 80000000 00000002 " + strings.Repeat("00000000", 4), Limits{MaxExtensions: 1}, ErrTooLong},
		{"name count huge", TypeName, "00000001 ffffffff", Limits{}, ErrTooLong},
		{"name count over data", TypeName, "00000001 00000002 " + strings.Repeat("00", 12), Limits{}, ErrShort},
		{"name count over limit", TypeName, "00000001 00000002 " + strings.Repeat("00", 24), Limits{MaxNames: 1}, ErrTooLong},
		{"name entry truncated", TypeName, "00000001 00000001 00000005 6162 00000000 00000000", Limits{}, ErrShort},
		{"data longer than packet", TypeData, "00000001 00000009 6162", Limits{}, ErrShort},
		{"data over packet limit", TypeData, "00000001 00000009 " + strings.Repeat("00", 9), Limits{MaxPacket: 8}, ErrTooLong},
		{"version extension unpaired", TypeVersion, "00000003 00000001 61", Limits{}, ErrShort},
		{"version too many extensions", TypeVersion, "00000003 " + strings.Repeat("0000000000000000", 3), Limits{MaxExtensions: 2}, ErrTooLong},
		{"unknown type", Type(99), "00000001", Limits{}, ErrUnknownType},
		{"write unsupported", TypeWrite, "00000001", Limits{}, ErrUnknownType},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m, err := Unmarshal(tc.typ, unhex(t, tc.hex), tc.lim)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v (msg %v), want %v", err, m, tc.want)
			}
			if m != nil {
				t.Fatalf("got a message with an error: %#v", m)
			}
		})
	}
}

func TestReadFrameErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		max  uint32
		want error
	}{
		{"clean EOF", "", 0, io.EOF},
		{"short header", "0000", 0, io.ErrUnexpectedEOF},
		{"zero length", "00000000", 0, ErrBadFrame},
		{"over max", "00000010 01", 8, ErrTooLong},
		{"huge", "ffffffff", 0, ErrTooLong},
		{"truncated body", "00000005 01 00", 0, io.ErrUnexpectedEOF},
		{"header only", "00000005", 0, io.ErrUnexpectedEOF},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := ReadFrame(bytes.NewReader(unhex(t, tc.in)), tc.max)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestReadFrameDoesNotAllocateHugeBody(t *testing.T) {
	t.Parallel()
	r := &countingReader{r: bytes.NewReader(unhex(t, "7fffffff 01"))}
	if _, _, err := ReadFrame(r, 1<<20); !errors.Is(err, ErrTooLong) {
		t.Fatalf("err = %v", err)
	}
	if r.n != 4 {
		t.Fatalf("read %d bytes, want only the 4-byte header", r.n)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestParseFrame(t *testing.T) {
	t.Parallel()
	if _, _, err := ParseFrame([]byte{0, 0}, 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short: %v", err)
	}
	if _, _, err := ParseFrame(unhex(t, "00000001 01 ff"), 0); !errors.Is(err, ErrTrailing) {
		t.Fatalf("trailing: %v", err)
	}
	if _, _, err := ParseFrame(unhex(t, "00000009 01"), 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated: %v", err)
	}
}

func TestMarshalLimit(t *testing.T) {
	t.Parallel()
	m := &Data{Header: Header{ID: 1}, Data: make([]byte, 100)}
	buf := []byte("keep")
	out, err := Marshal(buf, m, 50)
	if !errors.Is(err, ErrTooLong) {
		t.Fatalf("err = %v", err)
	}
	if string(out) != "keep" {
		t.Fatalf("Marshal must return buf unchanged on error, got %q", out)
	}
	if _, err := Marshal(nil, m, 109); err != nil {
		t.Fatalf("exact fit: %v", err)
	}
	if _, err := Marshal(nil, m, 108); !errors.Is(err, ErrTooLong) {
		t.Fatalf("one over: %v", err)
	}
}

func TestDecodedBytesAreCopies(t *testing.T) {
	t.Parallel()
	b := unhex(t, "00000001 00000002 6869")
	m, err := Unmarshal(TypeData, b, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] = 'X'
	if got := string(m.(*Data).Data); got != "hi" {
		t.Fatalf("data aliases the frame buffer: %q", got)
	}
}

func TestServerLimits(t *testing.T) {
	t.Parallel()
	l := ServerLimits{MaxPacket: 34000, MaxRead: 32768, MaxWrite: 32768, MaxOpenHandles: 0}
	b := l.AppendTo(nil)
	if len(b) != 32 {
		t.Fatalf("len %d", len(b))
	}
	got, err := ParseServerLimits(b)
	if err != nil || got != l {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := ParseServerLimits(b[:31]); !errors.Is(err, ErrShort) {
		t.Fatalf("short: %v", err)
	}
	if _, err := ParseServerLimits(append(b, 0)); !errors.Is(err, ErrTrailing) {
		t.Fatalf("trailing: %v", err)
	}
}

func TestVersionExtension(t *testing.T) {
	t.Parallel()
	v := &VersionReply{Version: 3, Extensions: []Extension{{"a@b", "1"}, {ExtLimits, "1"}}}
	if d, ok := v.Extension(ExtLimits); !ok || d != "1" {
		t.Fatal("limits not found")
	}
	if _, ok := v.Extension("nope"); ok {
		t.Fatal("unexpected extension")
	}
}

func TestPeekID(t *testing.T) {
	t.Parallel()
	if id, ok := PeekID([]byte{1, 2, 3, 4, 5}); !ok || id != 0x01020304 {
		t.Fatalf("id %x ok %v", id, ok)
	}
	if _, ok := PeekID([]byte{1, 2, 3}); ok {
		t.Fatal("short payload has no id")
	}
}

func TestStringers(t *testing.T) {
	t.Parallel()
	if TypeName.String() != "NAME" || Type(77).String() != "Type(77)" {
		t.Fatal("Type.String")
	}
	if StatusEOF.String() != "EOF" || Status(99).String() != "Status(99)" {
		t.Fatal("Status.String")
	}
}

func TestLimitsResolved(t *testing.T) {
	t.Parallel()
	l := Limits{}.Resolved()
	if l.MaxPacket != DefaultMaxPacket || l.MaxNames != DefaultMaxNames || l.MaxExtensions != DefaultMaxExtensions || l.MaxString != DefaultMaxString {
		t.Fatalf("defaults: %+v", l)
	}
	if got := (Limits{MaxPacket: 100}).Resolved().MaxString; got != 100 {
		t.Fatalf("MaxString must not exceed MaxPacket, got %d", got)
	}
}

func TestDecoderSticky(t *testing.T) {
	t.Parallel()
	d := NewDecoder([]byte{1}, Limits{})
	_ = d.Uint32()
	if d.Err() == nil {
		t.Fatal("want error")
	}
	if d.Byte() != 0 || d.Uint64() != 0 || d.String() != "" || d.Rest() != nil || d.Remaining() != 0 {
		t.Fatal("reads after an error must return zero values")
	}
	if !errors.Is(d.Finish(), ErrShort) {
		t.Fatal("Finish must return the first error")
	}
}

func FuzzPacket(f *testing.F) {
	seeds := []Message{
		&Init{Version: 3, Extensions: []Extension{{"a@b", "1"}}},
		&VersionReply{Version: 3, Extensions: []Extension{{ExtLimits, "1"}}},
		&Open{Header: Header{ID: 1}, Path: "/a", Flags: FlagRead, Attrs: fullAttrs()},
		&Read{Header: Header{ID: 1}, Handle: "h", Offset: 9, Len: 10},
		&Data{Header: Header{ID: 1}, Data: []byte("data")},
		&StatusReply{Header: Header{ID: 1}, Code: StatusEOF, Message: "EOF", Lang: "en"},
		&NameReply{Header: Header{ID: 1}, Entries: []NameEntry{{Filename: "f", Longname: "l", Attrs: fullAttrs()}}},
		&AttrsReply{Header: Header{ID: 1}, Attrs: fullAttrs()},
		&Extended{Header: Header{ID: 1}, Name: ExtLimits},
		&ExtendedReply{Header: Header{ID: 1}, Data: ServerLimits{1, 2, 3, 4}.AppendTo(nil)},
		&PathRequest{Header: Header{ID: 1}, Kind: TypeRealPath, Path: "."},
		&HandleRequest{Header: Header{ID: 1}, Kind: TypeReadDir, Handle: "d"},
		&Close{Header: Header{ID: 1}, Handle: "h"},
		&HandleReply{Header: Header{ID: 1}, Handle: "h"},
	}
	for _, m := range seeds {
		b, err := Marshal(nil, m, 0)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x68})
	lim := Limits{MaxPacket: 1 << 16, MaxNames: 64, MaxExtensions: 16, MaxString: 1 << 12}
	f.Fuzz(func(t *testing.T, in []byte) {
		typ, payload, err := ReadFrame(bytes.NewReader(in), lim.MaxPacket)
		if err != nil {
			return
		}
		if len(payload)+1 > int(lim.MaxPacket) {
			t.Fatalf("frame of %d bytes passed a %d limit", len(payload)+1, lim.MaxPacket)
		}
		m, err := Unmarshal(typ, payload, lim)
		if err != nil {
			return
		}
		// A decoded message must re-encode and decode to the same value.
		b, err := Marshal(nil, m, lim.MaxPacket)
		if err != nil {
			t.Fatalf("re-marshal %v: %v", typ, err)
		}
		typ2, p2, err := ParseFrame(b, lim.MaxPacket)
		if err != nil {
			t.Fatalf("re-parse: %v", err)
		}
		m2, err := Unmarshal(typ2, p2, lim)
		if err != nil {
			t.Fatalf("re-unmarshal: %v", err)
		}
		if !reflect.DeepEqual(m, m2) {
			t.Fatalf("round trip changed the message:\n%#v\n%#v", m, m2)
		}
	})
}

func FuzzAttrs(f *testing.F) {
	a := fullAttrs()
	e := NewEncoder(nil)
	e.Attrs(&a)
	f.Add(e.Bytes())
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff})
	lim := Limits{MaxExtensions: 16, MaxString: 1 << 10}
	f.Fuzz(func(t *testing.T, in []byte) {
		d := NewDecoder(in, lim)
		got := d.Attrs()
		if d.Err() != nil {
			if !reflect.DeepEqual(got, Attrs{}) {
				t.Fatalf("error with non-zero attrs %#v", got)
			}
			return
		}
		used := len(in) - d.Remaining()
		e := NewEncoder(nil)
		e.Attrs(&got)
		if !bytes.Equal(e.Bytes(), in[:used]) {
			t.Fatalf("re-encode differs:\n got %x\nwant %x", e.Bytes(), in[:used])
		}
	})
}
