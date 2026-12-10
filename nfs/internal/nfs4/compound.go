package nfs4

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/beatglow/fs/internal/sunrpc"
	"github.com/beatglow/fs/internal/xdr"
)

// Compound builds an NFSv4 COMPOUND request. It exposes only read-only
// operations; the generated types could encode writes, but nothing here
// builds them.
//
// The builder methods return the receiver so calls chain. A bad argument,
// such as an invalid name, is remembered and reported by [Call] before
// anything is sent. The zero value is a minor version 0 request without a
// tag.
type Compound struct {
	Tag   string
	Minor uint32

	ops []NfsArgop4
	err error
}

// ErrBadName is reported for a LOOKUP or SECINFO name that is empty, is "."
// or "..", or contains a slash or NUL byte.
var ErrBadName = errors.New("nfs4: invalid name component")

// Len returns the number of operations added so far.
func (c *Compound) Len() int { return len(c.ops) }

// Grow makes room for n more operations, so that adding them does not copy
// the operations already added. An NfsArgop4 is about 500 bytes, so growing
// a long compound one doubling at a time copies kilobytes. It returns the
// receiver.
func (c *Compound) Grow(n int) *Compound {
	c.ops = slices.Grow(c.ops, n)
	return c
}

func (c *Compound) add(op NfsArgop4) *Compound {
	c.ops = append(c.ops, op)
	return c
}

func (c *Compound) fail(err error) *Compound {
	if c.err == nil {
		c.err = err
	}
	return c
}

// ValidName reports whether name is usable as a LOOKUP or SECINFO
// component: see [ErrBadName].
func ValidName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("%w: %q", ErrBadName, name)
	}
	return nil
}

// PutRootFH adds PUTROOTFH.
func (c *Compound) PutRootFH() *Compound { return c.add(NfsArgop4{Argop: OP_PUTROOTFH}) }

// PutFH adds PUTFH with the given file handle.
func (c *Compound) PutFH(fh []byte) *Compound {
	return c.add(NfsArgop4{Argop: OP_PUTFH, Opputfh: &PUTFH4args{Object: NfsFh4(fh)}})
}

// Lookup adds LOOKUP of one name.
func (c *Compound) Lookup(name string) *Compound {
	if err := ValidName(name); err != nil {
		return c.fail(err)
	}
	return c.add(NfsArgop4{Argop: OP_LOOKUP, Oplookup: &LOOKUP4args{Objname: Component4(name)}})
}

// LookupP adds LOOKUPP.
func (c *Compound) LookupP() *Compound { return c.add(NfsArgop4{Argop: OP_LOOKUPP}) }

// GetAttr adds GETATTR for the attributes in bm.
func (c *Compound) GetAttr(bm Bitmap4) *Compound {
	return c.add(NfsArgop4{Argop: OP_GETATTR, Opgetattr: &GETATTR4args{Request: bm}})
}

// GetFH adds GETFH.
func (c *Compound) GetFH() *Compound { return c.add(NfsArgop4{Argop: OP_GETFH}) }

// Read adds READ.
func (c *Compound) Read(st Stateid4, off uint64, n uint32) *Compound {
	return c.add(NfsArgop4{Argop: OP_READ, Opread: &READ4args{Stateid: st, Offset: Offset4(off), Count: Count4(n)}})
}

// ReadDir adds READDIR. dircount bounds the directory information and
// maxcount the whole reply, both in bytes.
func (c *Compound) ReadDir(cookie uint64, verf [NFS4_VERIFIER_SIZE]byte, dircount, maxcount uint32, bm Bitmap4) *Compound {
	return c.add(NfsArgop4{Argop: OP_READDIR, Opreaddir: &READDIR4args{
		Cookie:      NfsCookie4(cookie),
		Cookieverf:  Verifier4(verf),
		Dircount:    Count4(dircount),
		Maxcount:    Count4(maxcount),
		AttrRequest: bm,
	}})
}

// ReadLink adds READLINK.
func (c *Compound) ReadLink() *Compound { return c.add(NfsArgop4{Argop: OP_READLINK}) }

// Access adds ACCESS with the given ACCESS4_* mask.
func (c *Compound) Access(mask uint32) *Compound {
	return c.add(NfsArgop4{Argop: OP_ACCESS, Opaccess: &ACCESS4args{Access: mask}})
}

// SaveFH adds SAVEFH.
func (c *Compound) SaveFH() *Compound { return c.add(NfsArgop4{Argop: OP_SAVEFH}) }

// RestoreFH adds RESTOREFH.
func (c *Compound) RestoreFH() *Compound { return c.add(NfsArgop4{Argop: OP_RESTOREFH}) }

// SecInfo adds SECINFO for one name.
func (c *Compound) SecInfo(name string) *Compound {
	if err := ValidName(name); err != nil {
		return c.fail(err)
	}
	return c.add(NfsArgop4{Argop: OP_SECINFO, Opsecinfo: &SECINFO4args{Name: Component4(name)}})
}

// Result is the decoded reply of a COMPOUND.
//
// Status is the status of the last operation executed, or a
// compound-level failure such as NFS4ERR_MINOR_VERS_MISMATCH with no
// operations. Ops holds one result for each executed operation, in
// request order; execution stops at the first failure.
type Result struct {
	Status Nfsstat4
	Tag    string
	Ops    []NfsResop4
}

// Call sends c to the server over rpc and decodes the reply.
//
// The returned error covers failures to exchange or decode the message
// (including a reply that does not match the request). A server-side
// failure is not an error here: it is in [Result.Status] and [Result.Err].
func Call(ctx context.Context, rpc *sunrpc.Client, c *Compound) (*Result, error) {
	if c.err != nil {
		return nil, c.err
	}
	args := COMPOUND4args{Tag: Utf8strCs(c.Tag), Minorversion: c.Minor, Argarray: c.ops}
	reply := compoundReply{maxOps: len(c.ops)}
	if err := rpc.Call(ctx, NFSPROC4_COMPOUND, &args, &reply); err != nil {
		return nil, err
	}
	res := &reply.res
	if err := checkReply(c.ops, res); err != nil {
		return nil, err
	}
	return &Result{Status: res.Status, Tag: string(res.Tag), Ops: res.Resarray}, nil
}

// compoundReply decodes a COMPOUND4res whose result array may not be longer
// than the request. The generated decoder sizes the array from the length
// the server sends, so a 256 KiB reply could make it allocate megabytes for
// results that checkReply would reject afterwards.
type compoundReply struct {
	res    COMPOUND4res
	maxOps int
}

// UnmarshalXDR implements [xdr.Unmarshaler]. Its layout is that of
// COMPOUND4res.UnmarshalXDR, with the array length checked before the
// allocation.
func (r *compoundReply) UnmarshalXDR(d *xdr.Decoder) error {
	v := &r.res
	*v = COMPOUND4res{}
	if err := v.Status.UnmarshalXDR(d); err != nil {
		return fmt.Errorf("COMPOUND4res.Status: %w", err)
	}
	if err := v.Tag.UnmarshalXDR(d); err != nil {
		return fmt.Errorf("COMPOUND4res.Tag: %w", err)
	}
	// ArrayLen reads a bound of 0 as "unbounded", so ask for at least 1 and
	// compare with maxOps here.
	n, err := d.ArrayLen(max(r.maxOps, 1))
	switch {
	case errors.Is(err, xdr.ErrTooLarge):
		return fmt.Errorf("%w: reply has more results than the %d operations sent: %w", ErrBadReply, r.maxOps, err)
	case err != nil:
		return fmt.Errorf("COMPOUND4res.Resarray: %w", err)
	case n > r.maxOps:
		return fmt.Errorf("%w: reply has %d results for %d operations", ErrBadReply, n, r.maxOps)
	}
	if n > 0 {
		v.Resarray = make([]NfsResop4, n)
	}
	for i := range v.Resarray {
		if err := v.Resarray[i].UnmarshalXDR(d); err != nil {
			return fmt.Errorf("COMPOUND4res.Resarray: %w", err)
		}
	}
	return nil
}

// ErrBadReply reports a COMPOUND reply that contradicts the request.
var ErrBadReply = errors.New("nfs4: reply does not match request")

func checkReply(ops []NfsArgop4, res *COMPOUND4res) error {
	if len(res.Resarray) > len(ops) {
		return fmt.Errorf("%w: %d results for %d operations", ErrBadReply, len(res.Resarray), len(ops))
	}
	for i := range res.Resarray {
		if res.Resarray[i].Resop != ops[i].Argop {
			return fmt.Errorf("%w: result %d is %v, want %v", ErrBadReply, i, res.Resarray[i].Resop, ops[i].Argop)
		}
	}
	if res.Status == NFS4_OK && len(res.Resarray) != len(ops) {
		return fmt.Errorf("%w: status OK with %d of %d results", ErrBadReply, len(res.Resarray), len(ops))
	}
	return nil
}
