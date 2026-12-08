package nfs4

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"personal/fs/internal/xdr"
)

func fullAttrs() *Attrs {
	return &Attrs{
		Mask:            MustRequest(supportedAttrs...),
		SupportedAttrs:  MustRequest(FATTR4_TYPE, FATTR4_SIZE),
		Type:            NF4REG,
		FHExpireType:    3,
		Change:          1<<40 + 7,
		Size:            5 << 20,
		FSID:            Fsid4{Major: 1, Minor: 2},
		LeaseTime:       90,
		RdattrError:     NFS4ERR_ACCESS,
		Filehandle:      []byte{1, 2, 3, 4, 5},
		FileID:          99,
		MaxName:         255,
		MaxRead:         1 << 20,
		Mode:            0o644,
		NumLinks:        2,
		Owner:           "root@example.com",
		OwnerGroup:      "1000",
		TimeAccess:      time.Unix(1700000000, 5).UTC(),
		TimeMetadata:    time.Unix(1700000001, 6).UTC(),
		TimeModify:      time.Unix(-5, 999999999).UTC(),
		MountedOnFileID: 12,
	}
}

func TestAttrsRoundTrip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   func() *Attrs
	}{
		{"all attributes", fullAttrs},
		{"subset", func() *Attrs {
			a := fullAttrs()
			a.Mask = MustRequest(FATTR4_SIZE, FATTR4_OWNER, FATTR4_MODE)
			return &Attrs{Mask: a.Mask, Size: a.Size, Owner: a.Owner, Mode: a.Mode}
		}},
		{"empty", func() *Attrs { return &Attrs{} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := tt.in()
			f, err := EncodeAttrs(in)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeAttrs(&f)
			if err != nil {
				t.Fatal(err)
			}
			if len(in.Mask) == 0 {
				in.Mask = Bitmap4{}
				got.Mask = Bitmap4{}
			}
			if !reflect.DeepEqual(got, in) {
				t.Errorf("round trip:\n got %+v\nwant %+v", got, in)
			}
		})
	}
}

func TestRequest(t *testing.T) {
	t.Parallel()
	bm, err := Request(FATTR4_TYPE, FATTR4_MOUNTED_ON_FILEID)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Bitmap4{1 << 30, 1 << 8}); !reflect.DeepEqual(bm, want) {
		t.Errorf("Request = %#x, want %#x", []uint32(bm), []uint32(want))
	}
	if !bm.HasBit(FATTR4_TYPE) || bm.HasBit(FATTR4_SIZE) || bm.HasBit(500) || bm.HasBit(-1) {
		t.Error("HasBit wrong")
	}
	if _, err := Request(FATTR4_ACL); !errors.Is(err, ErrUnknownAttr) {
		t.Errorf("Request(ACL) error = %v, want ErrUnknownAttr", err)
	}
	defer func() {
		if recover() == nil {
			t.Error("MustRequest did not panic")
		}
	}()
	MustRequest(FATTR4_ACL)
}

func TestDecodeAttrsErrors(t *testing.T) {
	t.Parallel()
	u32 := func(vs ...uint32) []byte {
		var e xdr.Encoder
		for _, v := range vs {
			e.Uint32(v)
		}
		return e.Bytes()
	}
	tests := []struct {
		name string
		f    Fattr4
		want error
	}{
		{"unknown bit", Fattr4{Attrmask: Bitmap4{1 << (31 - 12)}, AttrVals: u32(0)}, ErrUnknownAttr},
		{"unknown bit in later word", Fattr4{Attrmask: Bitmap4{0, 1 << 31}, AttrVals: u32(0)}, ErrUnknownAttr},
		{"short value", Fattr4{Attrmask: MustRequest(FATTR4_SIZE), AttrVals: u32(1)}, ErrBadAttrs},
		{"trailing bytes", Fattr4{Attrmask: MustRequest(FATTR4_MODE), AttrVals: u32(1, 2)}, ErrBadAttrs},
		{"bad nseconds", Fattr4{Attrmask: MustRequest(FATTR4_TIME_MODIFY), AttrVals: u32(0, 0, 2_000_000_000)}, ErrBadAttrs},
		{"handle too long", Fattr4{Attrmask: MustRequest(FATTR4_FILEHANDLE), AttrVals: append(u32(200), make([]byte, 200)...)}, ErrBadAttrs},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := DecodeAttrs(&tt.f); !errors.Is(err, tt.want) {
				t.Errorf("DecodeAttrs error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestEncodeAttrsUnknown(t *testing.T) {
	t.Parallel()
	_, err := EncodeAttrs(&Attrs{Mask: Bitmap4{1 << (31 - 12)}})
	if !errors.Is(err, ErrUnknownAttr) {
		t.Errorf("error = %v, want ErrUnknownAttr", err)
	}
	_, err = EncodeAttrs(&Attrs{Mask: MustRequest(FATTR4_FILEHANDLE), Filehandle: make([]byte, 300)})
	if err == nil {
		t.Error("oversized handle encoded")
	}
}

func FuzzDecodeAttrs(f *testing.F) {
	enc, err := EncodeAttrs(fullAttrs())
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(nil), []byte(nil))
	var mask xdr.Encoder
	if err := enc.Attrmask.MarshalXDR(&mask); err != nil {
		f.Fatal(err)
	}
	f.Add(mask.Bytes(), []byte(enc.AttrVals))
	f.Fuzz(func(t *testing.T, maskBytes, vals []byte) {
		var bm Bitmap4
		if err := bm.UnmarshalXDR(xdr.NewDecoder(maskBytes, xdr.Limits{})); err != nil {
			return
		}
		got, err := DecodeAttrs(&Fattr4{Attrmask: bm, AttrVals: vals})
		if err != nil {
			return
		}
		// Whatever decodes must re-encode to the same bytes.
		again, err := EncodeAttrs(got)
		if err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if string(again.AttrVals) != string(vals) {
			t.Errorf("re-encoded values differ:\n got %x\nwant %x", again.AttrVals, vals)
		}
	})
}
