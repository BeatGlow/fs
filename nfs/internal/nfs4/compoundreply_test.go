package nfs4

import (
	"errors"
	"runtime"
	"testing"

	"github.com/beatglow/fs/internal/xdr"
)

// forgedReply is a COMPOUND reply that claims n results and carries n zero
// words, the smallest body that passes the decoder's length-versus-input
// check. It has no real results.
func forgedReply(n int) []byte {
	var e xdr.Encoder
	e.Uint32(uint32(NFS4_OK))
	_ = e.Opaque(nil, 0) // tag
	e.Uint32(uint32(n))  //nolint:gosec // test sizes
	body := e.Bytes()
	return append(body, make([]byte, 4*n)...)
}

// allocated returns the bytes allocated while f runs.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// TestCompoundReplyRejectsLongArrayBeforeAllocating covers M1: a reply that
// claims 65536 results to a one-operation request fails with ErrBadReply
// without allocating the result array.
func TestCompoundReplyRejectsLongArrayBeforeAllocating(t *testing.T) {
	buf := forgedReply(1 << 16)

	var err error
	got := allocated(func() {
		r := compoundReply{maxOps: 1}
		err = r.UnmarshalXDR(xdr.NewDecoder(buf, xdr.Limits{}))
	})
	if !errors.Is(err, ErrBadReply) || !errors.Is(err, xdr.ErrTooLarge) {
		t.Fatalf("UnmarshalXDR error = %v, want ErrBadReply wrapping xdr.ErrTooLarge", err)
	}
	if got > 64<<10 {
		t.Errorf("rejecting the reply allocated %d bytes, want under 64 KiB", got)
	}

	// Control: the generated decoder allocates the array before it fails on
	// the first (empty) result.
	base := allocated(func() {
		var res COMPOUND4res
		_ = res.UnmarshalXDR(xdr.NewDecoder(buf, xdr.Limits{}))
	})
	t.Logf("generated decoder allocates %d bytes for the same reply", base)
}

func TestCompoundReplyAcceptsShorterArrays(t *testing.T) {
	t.Parallel()
	res := &COMPOUND4res{Status: NFS4_OK, Tag: Utf8strCs("t"), Resarray: []NfsResop4{{Resop: OP_PUTFH, Opputfh: &PUTFH4res{}}}}
	var e xdr.Encoder
	if err := res.MarshalXDR(&e); err != nil {
		t.Fatal(err)
	}
	for _, maxOps := range []int{1, 2, 16} {
		r := compoundReply{maxOps: maxOps}
		if err := r.UnmarshalXDR(xdr.NewDecoder(e.Bytes(), xdr.Limits{})); err != nil {
			t.Errorf("UnmarshalXDR with maxOps %d: %v", maxOps, err)
		}
		if len(r.res.Resarray) != 1 || string(r.res.Tag) != "t" {
			t.Errorf("maxOps %d decoded %+v, want one result and tag t", maxOps, r.res)
		}
	}
}

// FuzzBoundedCompoundReply feeds arbitrary bytes to the COMPOUND reply decoder. It
// must return an error or a reply with at most maxOps results, and never
// panic.
func FuzzBoundedCompoundReply(f *testing.F) {
	ok := &COMPOUND4res{Status: NFS4_OK, Resarray: []NfsResop4{{Resop: OP_PUTFH, Opputfh: &PUTFH4res{}}}}
	var e xdr.Encoder
	if err := ok.MarshalXDR(&e); err != nil {
		f.Fatal(err)
	}
	f.Add(e.Bytes(), uint8(1))
	f.Add(forgedReply(8), uint8(1))
	f.Add([]byte{}, uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, maxOps uint8) {
		r := compoundReply{maxOps: int(maxOps)}
		if err := r.UnmarshalXDR(xdr.NewDecoder(data, xdr.Limits{})); err != nil {
			return
		}
		if len(r.res.Resarray) > int(maxOps) {
			t.Errorf("decoded %d results for maxOps %d", len(r.res.Resarray), maxOps)
		}
	})
}
