package nfs4

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/BeatGlow/fs/internal/xdr"
)

func marshal(t *testing.T, m xdr.Marshaler) []byte {
	t.Helper()
	var e xdr.Encoder
	if err := m.MarshalXDR(&e); err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return e.Bytes()
}

func unmarshal(b []byte, u xdr.Unmarshaler, limits xdr.Limits) error {
	d := xdr.NewDecoder(b, limits)
	if err := u.UnmarshalXDR(d); err != nil {
		return err
	}
	if d.Remaining() != 0 {
		return errors.New("trailing bytes")
	}
	return nil
}

func roundTrip[T any, P interface {
	*T
	xdr.Marshaler
	xdr.Unmarshaler
}](t *testing.T, in T) {
	t.Helper()
	b := marshal(t, P(&in))
	var out T
	if err := unmarshal(b, P(&out), xdr.Limits{}); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip mismatch:\n got %+v\nwant %+v", out, in)
	}
}

func TestCompoundArgsWireFormat(t *testing.T) {
	t.Parallel()
	args := COMPOUND4args{
		Tag:          Utf8strCs("t"),
		Minorversion: 1,
		Argarray: []NfsArgop4{
			{Argop: OP_PUTROOTFH},
			{Argop: OP_LOOKUP, Oplookup: &LOOKUP4args{Objname: Component4("a")}},
			{Argop: OP_GETFH},
		},
	}
	want := []byte{
		0, 0, 0, 1, 't', 0, 0, 0, // tag
		0, 0, 0, 1, // minorversion
		0, 0, 0, 3, // argarray length
		0, 0, 0, 24, // OP_PUTROOTFH
		0, 0, 0, 15, 0, 0, 0, 1, 'a', 0, 0, 0, // OP_LOOKUP "a"
		0, 0, 0, 10, // OP_GETFH
	}
	if got := marshal(t, &args); !bytes.Equal(got, want) {
		t.Errorf("wire format:\n got % x\nwant % x", got, want)
	}
	roundTrip(t, args)
}

func TestCompoundArgsRoundTrip(t *testing.T) {
	t.Parallel()
	fh := NfsFh4{1, 2, 3, 4, 5}
	args := COMPOUND4args{
		Tag:          Utf8strCs("round trip"),
		Minorversion: 2,
		Argarray: []NfsArgop4{
			{Argop: OP_SEQUENCE, Opsequence: &SEQUENCE4args{Sessionid: Sessionid4{1}, Sequenceid: 7, Slotid: 1, HighestSlotid: 3, Cachethis: true}},
			{Argop: OP_PUTFH, Opputfh: &PUTFH4args{Object: fh}},
			{Argop: OP_GETATTR, Opgetattr: &GETATTR4args{Request: Bitmap4{0x10, 0x20}}},
			{Argop: OP_READDIR, Opreaddir: &READDIR4args{Cookie: 9, Cookieverf: Verifier4{1, 2}, Dircount: 100, Maxcount: 200, AttrRequest: Bitmap4{1}}},
			{Argop: OP_WRITE, Opwrite: &WRITE4args{Offset: 5, Stable: FILE_SYNC4, Data: []byte("abc")}},
		},
	}
	roundTrip(t, args)
}

func TestCompoundResRoundTrip(t *testing.T) {
	t.Parallel()
	res := COMPOUND4res{
		Status: NFS4_OK,
		Tag:    Utf8strCs("r"),
		Resarray: []NfsResop4{
			{Resop: OP_PUTFH, Opputfh: &PUTFH4res{Status: NFS4_OK}},
			{Resop: OP_GETFH, Opgetfh: &GETFH4res{Status: NFS4_OK, Resok4: &GETFH4resok{Object: NfsFh4{9}}}},
			{Resop: OP_READ, Opread: &READ4res{Status: NFS4_OK, Resok4: &READ4resok{Eof: true, Data: []byte("data")}}},
			{Resop: OP_LOOKUP, Oplookup: &LOOKUP4res{Status: NFS4ERR_NOENT}},
			{Resop: OP_ILLEGAL, Opillegal: &ILLEGAL4res{Status: NFS4ERR_OP_ILLEGAL}},
		},
	}
	roundTrip(t, res)
}

func TestReaddirChain(t *testing.T) {
	t.Parallel()
	const n = 300
	var head *Entry4
	for i := n; i > 0; i-- {
		head = &Entry4{
			Cookie:    NfsCookie4(i),
			Name:      Component4("file"),
			Attrs:     Fattr4{Attrmask: Bitmap4{1 << 3}, AttrVals: Attrlist4{0, 0, 0, 0, 0, 0, 0, byte(i)}}, //nolint:gosec // i <= 300 wraps harmlessly in test data
			Nextentry: head,
		}
	}
	res := COMPOUND4res{Resarray: []NfsResop4{{
		Resop: OP_READDIR,
		Opreaddir: &READDIR4res{Status: NFS4_OK, Resok4: &READDIR4resok{
			Cookieverf: Verifier4{7},
			Reply:      Dirlist4{Entries: head, Eof: true},
		}},
	}}}
	roundTrip(t, res)

	// A reply with more entries than the decoder allows is refused.
	b := marshal(t, &res)
	var out COMPOUND4res
	err := unmarshal(b, &out, xdr.Limits{MaxDepth: n / 2})
	if !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("MarshalXDR error = %v, want ErrTooLarge", err)
	}
}

func TestReaddirEmpty(t *testing.T) {
	t.Parallel()
	roundTrip(t, READDIR4res{Status: NFS4_OK, Resok4: &READDIR4resok{Reply: Dirlist4{Eof: true}}})
	roundTrip(t, READDIR4res{Status: NFS4ERR_BAD_COOKIE})
}

func TestFattr4RoundTrip(t *testing.T) {
	t.Parallel()
	roundTrip(t, Fattr4{})
	roundTrip(t, Fattr4{Attrmask: Bitmap4{0x00000018, 0x00800000}, AttrVals: Attrlist4{1, 2, 3, 4, 5}})
}

func TestAttributeValueTypes(t *testing.T) {
	t.Parallel()
	roundTrip(t, Fattr4Size(1<<40))
	roundTrip(t, Fattr4Mode(0o755))
	roundTrip(t, Fattr4Type(NF4DIR))
	roundTrip(t, Fattr4Change(5))
	roundTrip(t, Fattr4Fsid(Fsid4{Major: 1, Minor: 2}))
	roundTrip(t, Fattr4Filehandle(NfsFh4{1, 2, 3}))
	roundTrip(t, Fattr4Owner(Utf8strMixed("root@example.com")))
	roundTrip(t, Fattr4TimeModify(Nfstime4{Seconds: -5, Nseconds: 7}))
	roundTrip(t, Fattr4SupportedAttrs(Bitmap4{1, 2, 3}))
	roundTrip(t, Fattr4RdattrError(NFS4ERR_MOVED))
	roundTrip(t, Fattr4LeaseTime(90))
	roundTrip(t, Fattr4Maxread(1<<20))
	roundTrip(t, Fattr4MountedOnFileid(42))
}

func TestFilehandleLimit(t *testing.T) {
	t.Parallel()
	var e xdr.Encoder
	fh := NfsFh4(make([]byte, NFS4_FHSIZE+1))
	if err := fh.MarshalXDR(&e); !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("encode: error = %v, want ErrTooLarge", err)
	}
	b := marshal(t, &PUTFH4args{Object: make(NfsFh4, NFS4_FHSIZE)})
	b[3] = NFS4_FHSIZE + 1 // length prefix of the file handle
	b = append(b, 0, 0, 0)
	var out PUTFH4args
	if err := unmarshal(b, &out, xdr.Limits{}); !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("decode: error = %v, want ErrTooLarge", err)
	}
}

func TestExchangeID(t *testing.T) {
	t.Parallel()
	roundTrip(t, EXCHANGEID4args{
		Clientowner:  ClientOwner4{Verifier: Verifier4{1, 2, 3}, Ownerid: []byte("client-id")},
		Flags:        0x101,
		StateProtect: StateProtect4A{How: SP4_NONE},
		ClientImplId: []NfsImplId4{{Domain: Utf8strCis("example.com"), Name: Utf8strCs("fs"), Date: Nfstime4{Seconds: 1}}},
	})
	roundTrip(t, EXCHANGEID4res{Status: NFS4_OK, Resok4: &EXCHANGEID4resok{
		Clientid:     0xabcdef,
		Sequenceid:   1,
		Flags:        0x20000,
		StateProtect: StateProtect4R{How: SP4_NONE},
		ServerOwner:  ServerOwner4{MinorId: 1, MajorId: []byte("srv")},
		ServerScope:  []byte("scope"),
	}})
	roundTrip(t, EXCHANGEID4res{Status: NFS4ERR_CLID_INUSE})
}

func TestCreateSession(t *testing.T) {
	t.Parallel()
	attrs := ChannelAttrs4{Maxrequestsize: 1 << 20, Maxresponsesize: 1 << 20, Maxoperations: 8, Maxrequests: 16}
	roundTrip(t, CREATESESSION4args{
		Clientid:      7,
		Sequence:      1,
		ForeChanAttrs: attrs,
		BackChanAttrs: attrs,
		CbProgram:     0x40000000,
		SecParms: []CallbackSecParms4{
			{CbSecflavor: AUTH_NONE},
			{CbSecflavor: AUTH_SYS, CbspSysCred: &AuthsysParms{Stamp: 1, Machinename: "host", Uid: 1000, Gid: 1000, Gids: []uint32{4, 5}}},
		},
	})
	roundTrip(t, CREATESESSION4res{Status: NFS4_OK, Resok4: &CREATESESSION4resok{
		Sessionid: Sessionid4{1, 2, 3}, Sequence: 1, ForeChanAttrs: attrs, BackChanAttrs: attrs,
	}})
	roundTrip(t, CREATESESSION4res{Status: NFS4ERR_STALE_CLIENTID})
}

func TestUnionValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		m    xdr.Marshaler
	}{
		{"arm missing", &NfsArgop4{Argop: OP_PUTFH}},
		{"unknown op", &NfsArgop4{Argop: 9999}},
		{"arm for void op", &NfsArgop4{Argop: OP_GETFH, Opputfh: &PUTFH4args{}}},
		{"two arms", &NfsArgop4{Argop: OP_PUTFH, Opputfh: &PUTFH4args{}, Oplookup: &LOOKUP4args{}}},
		{"resok without ok", &READ4res{Status: NFS4ERR_IO, Resok4: &READ4resok{}}},
		{"resok missing", &READ4res{Status: NFS4_OK}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var e xdr.Encoder
			if err := tt.m.MarshalXDR(&e); !errors.Is(err, xdr.ErrInvalid) {
				t.Errorf("MarshalXDR error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestUnknownOpcodeRejectedOnDecode(t *testing.T) {
	t.Parallel()
	var op NfsResop4
	err := unmarshal([]byte{0, 0, 0x27, 0x0f}, &op, xdr.Limits{})
	if !errors.Is(err, xdr.ErrInvalid) {
		t.Errorf("UnmarshalXDR error = %v, want ErrInvalid", err)
	}
}

func TestUnknownStatusIsKept(t *testing.T) {
	t.Parallel()
	var r PUTFH4res
	if err := unmarshal([]byte{0, 0, 0x4e, 0x20}, &r, xdr.Limits{}); err != nil || r.Status != 20000 {
		t.Errorf("UnmarshalXDR status = %v, err = %v, want 20000, nil", r.Status, err)
	}
	if got := r.Status.String(); got != "Nfsstat4(20000)" {
		t.Errorf("String() = %q", got)
	}
	if got := NFS4ERR_NOENT.String(); got != "NFS4ERR_NOENT" {
		t.Errorf("String() = %q", got)
	}
}

func TestConstants(t *testing.T) {
	t.Parallel()
	if NFS4_FHSIZE != 128 || NFS4_VERIFIER_SIZE != 8 || NFS4_PROGRAM != 100003 || NFSPROC4_COMPOUND != 1 {
		t.Error("constants do not match the specification")
	}
}

func FuzzCompoundReply(f *testing.F) {
	f.Add([]byte{})
	f.Add(marshalSeed(f, &COMPOUND4res{Tag: Utf8strCs("x"), Resarray: []NfsResop4{
		{Resop: OP_PUTFH, Opputfh: &PUTFH4res{}},
		{Resop: OP_GETFH, Opgetfh: &GETFH4res{Resok4: &GETFH4resok{Object: NfsFh4{1}}}},
		{Resop: OP_READDIR, Opreaddir: &READDIR4res{Resok4: &READDIR4resok{Reply: Dirlist4{
			Entries: &Entry4{Name: Component4("a"), Nextentry: &Entry4{Name: Component4("b")}}, Eof: true,
		}}}},
	}}))
	f.Add(marshalSeed(f, &COMPOUND4res{Status: NFS4ERR_BADXDR}))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, in []byte) {
		var res COMPOUND4res
		d := xdr.NewDecoder(in, xdr.Limits{MaxOpaque: 1 << 16, MaxArray: 1 << 12, MaxDepth: 1 << 10})
		if err := res.UnmarshalXDR(d); err != nil {
			return
		}
		// Whatever decoded cleanly must re-encode and decode to the same value.
		var e xdr.Encoder
		if err := res.MarshalXDR(&e); err != nil {
			return // e.g. a union the encoder considers inconsistent
		}
		var again COMPOUND4res
		if err := again.UnmarshalXDR(xdr.NewDecoder(e.Bytes(), xdr.Limits{MaxOpaque: 1 << 16, MaxArray: 1 << 12, MaxDepth: 1 << 10})); err != nil {
			t.Fatalf("re-decode: %v", err)
		}
		if !reflect.DeepEqual(res, again) {
			t.Fatalf("re-decoded value differs")
		}
	})
}

func marshalSeed(f *testing.F, m xdr.Marshaler) []byte {
	f.Helper()
	var e xdr.Encoder
	if err := m.MarshalXDR(&e); err != nil {
		f.Fatal(err)
	}
	return e.Bytes()
}
