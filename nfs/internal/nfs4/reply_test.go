package nfs4

import (
	"errors"
	"testing"

	"github.com/BeatGlow/fs/internal/xdr"
)

func TestCheckReply(t *testing.T) {
	t.Parallel()
	ops := []NfsArgop4{{Argop: OP_PUTFH}, {Argop: OP_GETFH}}
	putfh := NfsResop4{Resop: OP_PUTFH}
	getfh := NfsResop4{Resop: OP_GETFH}
	tests := []struct {
		name    string
		res     COMPOUND4res
		wantErr bool
	}{
		{"complete", COMPOUND4res{Resarray: []NfsResop4{putfh, getfh}}, false},
		{"failed part way", COMPOUND4res{Status: NFS4ERR_STALE, Resarray: []NfsResop4{putfh}}, false},
		{"failed with no results", COMPOUND4res{Status: NFS4ERR_MINOR_VERS_MISMATCH}, false},
		{"too many results", COMPOUND4res{Status: NFS4ERR_STALE, Resarray: []NfsResop4{putfh, getfh, getfh}}, true},
		{"wrong operation", COMPOUND4res{Status: NFS4ERR_STALE, Resarray: []NfsResop4{getfh}}, true},
		{"OK but short", COMPOUND4res{Resarray: []NfsResop4{putfh}}, true},
		{"OK and empty", COMPOUND4res{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkReply(ops, &tt.res)
			if tt.wantErr != errors.Is(err, ErrBadReply) || (err != nil) != tt.wantErr {
				t.Errorf("checkReply = %v, want ErrBadReply: %v", err, tt.wantErr)
			}
		})
	}
}

// TestCompoundReplyTruncated cuts a valid reply short at every word. Each
// prefix fails, and the error names the part that ran out.
func TestCompoundReplyTruncated(t *testing.T) {
	t.Parallel()
	res := &COMPOUND4res{Status: NFS4_OK, Tag: Utf8strCs("tag"), Resarray: []NfsResop4{
		{Resop: OP_PUTFH, Opputfh: &PUTFH4res{}},
		{Resop: OP_GETFH, Opgetfh: &GETFH4res{Resok4: &GETFH4resok{Object: []byte{1, 2, 3}}}},
	}}
	var e xdr.Encoder
	if err := res.MarshalXDR(&e); err != nil {
		t.Fatal(err)
	}
	wire := e.Bytes()
	for n := 0; n < len(wire); n += 4 {
		r := compoundReply{maxOps: 2}
		if err := r.UnmarshalXDR(xdr.NewDecoder(wire[:n], xdr.Limits{})); err == nil {
			t.Errorf("prefix of %d of %d bytes decoded", n, len(wire))
		}
	}
	r := compoundReply{maxOps: 2}
	if err := r.UnmarshalXDR(xdr.NewDecoder(wire, xdr.Limits{})); err != nil || len(r.res.Resarray) != 2 {
		t.Errorf("whole reply: %v, %d results", err, len(r.res.Resarray))
	}
	// More results than operations sent, but few enough to read.
	r = compoundReply{maxOps: 1}
	if err := r.UnmarshalXDR(xdr.NewDecoder(wire, xdr.Limits{})); !errors.Is(err, ErrBadReply) {
		t.Errorf("two results for one operation: err = %v, want ErrBadReply", err)
	}
	// A decoder with a smaller array limit than maxOps reports the limit.
	r = compoundReply{maxOps: 8}
	if err := r.UnmarshalXDR(xdr.NewDecoder(wire, xdr.Limits{MaxArray: 1})); !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("array limit 1: err = %v, want ErrTooLarge", err)
	}
}

func TestDecodeTimeTruncated(t *testing.T) {
	t.Parallel()
	var e xdr.Encoder
	e.Int64(5)
	e.Uint32(999_999_999)
	for n, wantErr := range map[int]bool{0: true, 4: true, 8: true, 11: true, 12: false} {
		got, err := decodeTime(xdr.NewDecoder(e.Bytes()[:n], xdr.Limits{}))
		if (err != nil) != wantErr {
			t.Errorf("%d bytes: err = %v, want error: %v", n, err, wantErr)
		}
		if err == nil && (got.Unix() != 5 || got.Nanosecond() != 999_999_999) {
			t.Errorf("decoded %v", got)
		}
	}
}

func TestAttrsHas(t *testing.T) {
	t.Parallel()
	a := &Attrs{Mask: MustRequest(FATTR4_SIZE, FATTR4_MODE)}
	for attr, want := range map[int]bool{FATTR4_SIZE: true, FATTR4_MODE: true, FATTR4_TYPE: false, FATTR4_MOUNTED_ON_FILEID: false} {
		if a.Has(attr) != want {
			t.Errorf("Has(%d) = %v, want %v", attr, !want, want)
		}
	}
}
