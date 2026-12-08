package nfs4

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"personal/fs/internal/xdr"
)

// ErrUnknownAttr reports an attribute number that this package cannot
// encode or decode. A fattr4 holds its values back to back without framing,
// so one unknown attribute makes everything after it undecodable.
var ErrUnknownAttr = errors.New("nfs4: unsupported attribute")

// ErrBadAttrs reports a malformed attribute value list.
var ErrBadAttrs = errors.New("nfs4: malformed attributes")

// supportedAttrs are the attribute numbers [Attrs] can carry.
var supportedAttrs = []int{
	FATTR4_SUPPORTED_ATTRS, FATTR4_TYPE, FATTR4_FH_EXPIRE_TYPE, FATTR4_CHANGE,
	FATTR4_SIZE, FATTR4_FSID, FATTR4_LEASE_TIME, FATTR4_RDATTR_ERROR,
	FATTR4_FILEHANDLE, FATTR4_FILEID, FATTR4_MAXNAME, FATTR4_MAXREAD,
	FATTR4_MODE, FATTR4_NUMLINKS, FATTR4_OWNER, FATTR4_OWNER_GROUP,
	FATTR4_TIME_ACCESS, FATTR4_TIME_METADATA, FATTR4_TIME_MODIFY,
	FATTR4_MOUNTED_ON_FILEID,
}

// Request builds an attribute bitmap for GETATTR and READDIR. It fails with
// [ErrUnknownAttr] for an attribute that [DecodeAttrs] could not decode.
func Request(attrs ...int) (Bitmap4, error) {
	var bm Bitmap4
	for _, a := range attrs {
		if !slices.Contains(supportedAttrs, a) {
			return nil, fmt.Errorf("%w: %d", ErrUnknownAttr, a)
		}
		w := a / 32
		for len(bm) <= w {
			bm = append(bm, 0)
		}
		bm[w] |= 1 << (31 - uint(a%32))
	}
	return bm, nil
}

// MustRequest is like [Request] but panics on an unsupported attribute. Use
// it for package-level values.
func MustRequest(attrs ...int) Bitmap4 {
	bm, err := Request(attrs...)
	if err != nil {
		panic(err)
	}
	return bm
}

// HasBit reports whether attribute a is set in bm.
func (bm Bitmap4) HasBit(a int) bool {
	w := a / 32
	return a >= 0 && w < len(bm) && bm[w]&(1<<(31-uint(a%32))) != 0
}

// Attrs is the decoded form of the attributes this package knows. Mask
// says which fields are set; the others are zero values.
type Attrs struct {
	Mask Bitmap4

	SupportedAttrs  Bitmap4
	Type            NfsFtype4
	FHExpireType    uint32
	Change          uint64
	Size            uint64
	FSID            Fsid4
	LeaseTime       uint32
	RdattrError     Nfsstat4
	Filehandle      []byte
	FileID          uint64
	MaxName         uint32
	MaxRead         uint64
	Mode            uint32
	NumLinks        uint32
	Owner           string
	OwnerGroup      string
	TimeAccess      time.Time
	TimeMetadata    time.Time
	TimeModify      time.Time
	MountedOnFileID uint64
}

// Has reports whether attribute attr was present.
func (a *Attrs) Has(attr int) bool { return a.Mask.HasBit(attr) }

func decodeTime(d *xdr.Decoder) (time.Time, error) {
	sec, err := d.Int64()
	if err != nil {
		return time.Time{}, err
	}
	nsec, err := d.Uint32()
	if err != nil {
		return time.Time{}, err
	}
	if nsec >= 1_000_000_000 {
		return time.Time{}, fmt.Errorf("%w: nseconds %d", ErrBadAttrs, nsec)
	}
	return time.Unix(sec, int64(nsec)).UTC(), nil
}

func encodeTime(e *xdr.Encoder, t time.Time) {
	e.Int64(t.Unix())
	e.Uint32(uint32(t.Nanosecond())) //nolint:gosec // 0 <= ns < 1e9
}

// forEachBit calls fn for each set bit of bm in ascending order.
func forEachBit(bm Bitmap4, fn func(n int) error) error {
	for w, word := range bm {
		for b := range 32 {
			if word&(1<<(31-uint(b))) == 0 {
				continue
			}
			if err := fn(w*32 + b); err != nil {
				return err
			}
		}
	}
	return nil
}

// DecodeAttrs decodes f. Values are read strictly in ascending bit order.
// A bit this package does not know fails with [ErrUnknownAttr]; a short or
// invalid value, or trailing bytes after the last value, fails with
// [ErrBadAttrs].
func DecodeAttrs(f *Fattr4) (*Attrs, error) {
	a := &Attrs{Mask: slices.Clone(f.Attrmask)}
	d := xdr.NewDecoder(f.AttrVals, xdr.Limits{})
	err := forEachBit(f.Attrmask, func(n int) error { return a.decodeOne(d, n) })
	if err != nil {
		return nil, err
	}
	if d.Remaining() != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrBadAttrs, d.Remaining())
	}
	return a, nil
}

func (a *Attrs) decodeOne(d *xdr.Decoder, n int) (err error) {
	defer func() {
		if err != nil && !errors.Is(err, ErrUnknownAttr) && !errors.Is(err, ErrBadAttrs) {
			err = fmt.Errorf("%w: attribute %d: %w", ErrBadAttrs, n, err)
		}
	}()
	switch n {
	case FATTR4_SUPPORTED_ATTRS:
		var bm Bitmap4
		if err = bm.UnmarshalXDR(d); err == nil {
			a.SupportedAttrs = bm
		}
	case FATTR4_TYPE:
		var v int32
		v, err = d.Int32()
		a.Type = NfsFtype4(v)
	case FATTR4_FH_EXPIRE_TYPE:
		a.FHExpireType, err = d.Uint32()
	case FATTR4_CHANGE:
		a.Change, err = d.Uint64()
	case FATTR4_SIZE:
		a.Size, err = d.Uint64()
	case FATTR4_FSID:
		if a.FSID.Major, err = d.Uint64(); err == nil {
			a.FSID.Minor, err = d.Uint64()
		}
	case FATTR4_LEASE_TIME:
		a.LeaseTime, err = d.Uint32()
	case FATTR4_RDATTR_ERROR:
		var v int32
		v, err = d.Int32()
		a.RdattrError = Nfsstat4(v)
	case FATTR4_FILEHANDLE:
		a.Filehandle, err = d.Opaque(NFS4_FHSIZE)
	case FATTR4_FILEID:
		a.FileID, err = d.Uint64()
	case FATTR4_MAXNAME:
		a.MaxName, err = d.Uint32()
	case FATTR4_MAXREAD:
		a.MaxRead, err = d.Uint64()
	case FATTR4_MODE:
		a.Mode, err = d.Uint32()
	case FATTR4_NUMLINKS:
		a.NumLinks, err = d.Uint32()
	case FATTR4_OWNER:
		a.Owner, err = d.String(0)
	case FATTR4_OWNER_GROUP:
		a.OwnerGroup, err = d.String(0)
	case FATTR4_TIME_ACCESS:
		a.TimeAccess, err = decodeTime(d)
	case FATTR4_TIME_METADATA:
		a.TimeMetadata, err = decodeTime(d)
	case FATTR4_TIME_MODIFY:
		a.TimeModify, err = decodeTime(d)
	case FATTR4_MOUNTED_ON_FILEID:
		a.MountedOnFileID, err = d.Uint64()
	default:
		return fmt.Errorf("%w: %d", ErrUnknownAttr, n)
	}
	return err
}

// EncodeAttrs encodes the attributes selected by a.Mask into a fattr4. It is
// the inverse of [DecodeAttrs] and serves servers and tests.
func EncodeAttrs(a *Attrs) (Fattr4, error) {
	var e xdr.Encoder
	if err := forEachBit(a.Mask, func(n int) error { return a.encodeOne(&e, n) }); err != nil {
		return Fattr4{}, err
	}
	return Fattr4{Attrmask: slices.Clone(a.Mask), AttrVals: e.Bytes()}, nil
}

func (a *Attrs) encodeOne(e *xdr.Encoder, n int) error {
	switch n {
	case FATTR4_SUPPORTED_ATTRS:
		bm := a.SupportedAttrs
		return bm.MarshalXDR(e)
	case FATTR4_TYPE:
		e.Int32(int32(a.Type))
	case FATTR4_FH_EXPIRE_TYPE:
		e.Uint32(a.FHExpireType)
	case FATTR4_CHANGE:
		e.Uint64(a.Change)
	case FATTR4_SIZE:
		e.Uint64(a.Size)
	case FATTR4_FSID:
		e.Uint64(a.FSID.Major)
		e.Uint64(a.FSID.Minor)
	case FATTR4_LEASE_TIME:
		e.Uint32(a.LeaseTime)
	case FATTR4_RDATTR_ERROR:
		e.Int32(int32(a.RdattrError))
	case FATTR4_FILEHANDLE:
		return e.Opaque(a.Filehandle, NFS4_FHSIZE)
	case FATTR4_FILEID:
		e.Uint64(a.FileID)
	case FATTR4_MAXNAME:
		e.Uint32(a.MaxName)
	case FATTR4_MAXREAD:
		e.Uint64(a.MaxRead)
	case FATTR4_MODE:
		e.Uint32(a.Mode)
	case FATTR4_NUMLINKS:
		e.Uint32(a.NumLinks)
	case FATTR4_OWNER:
		return e.String(a.Owner, 0)
	case FATTR4_OWNER_GROUP:
		return e.String(a.OwnerGroup, 0)
	case FATTR4_TIME_ACCESS:
		encodeTime(e, a.TimeAccess)
	case FATTR4_TIME_METADATA:
		encodeTime(e, a.TimeMetadata)
	case FATTR4_TIME_MODIFY:
		encodeTime(e, a.TimeModify)
	case FATTR4_MOUNTED_ON_FILEID:
		e.Uint64(a.MountedOnFileID)
	default:
		return fmt.Errorf("%w: %d", ErrUnknownAttr, n)
	}
	return nil
}
