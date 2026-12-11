package nfstest

import (
	"slices"
	"time"

	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

const (
	owner        = "root"
	ownerGroup   = "root"
	maxLinkCount = 32000
)

// attrCtx is what an attribute encoder can look at.
type attrCtx struct {
	s     *Server
	minor uint32
	obj   object
	fh    []byte

	// mountedOn is the file ID reported by mounted_on_fileid.
	mountedOn uint64

	// fsid distinguishes the pseudo-fs from the export.
	fsid nfs4.Fsid4
}

type attrDef struct {
	bit      uint32
	minMinor uint32
	enc      func(c *attrCtx, e *xdr.Encoder)
}

// attrTable lists the supported attributes in bit order. GETATTR and READDIR
// encode the requested subset in this order, as RFC 7530 section 5.8 requires.
var attrTable []attrDef

func init() {
	attrTable = []attrDef{
		{nfs4.FATTR4_SUPPORTED_ATTRS, 0, func(c *attrCtx, e *xdr.Encoder) {
			bm := supportedBitmap(c.minor)
			_ = e.ArrayLen(len(bm), 0)
			for _, w := range bm {
				e.Uint32(w)
			}
		}},
		{nfs4.FATTR4_TYPE, 0, func(c *attrCtx, e *xdr.Encoder) { e.Int32(int32(c.obj.typ)) }},
		{nfs4.FATTR4_FH_EXPIRE_TYPE, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Uint32(nfs4.FH4_PERSISTENT) }},
		{nfs4.FATTR4_CHANGE, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint64(c.s.changeOf(c.obj)) }},
		{nfs4.FATTR4_SIZE, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint64(c.sizeOf()) }},
		{nfs4.FATTR4_LINK_SUPPORT, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(false) }},
		{nfs4.FATTR4_SYMLINK_SUPPORT, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(true) }},
		{nfs4.FATTR4_NAMED_ATTR, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(false) }},
		{nfs4.FATTR4_FSID, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint64(c.fsid.Major); e.Uint64(c.fsid.Minor) }},
		{nfs4.FATTR4_UNIQUE_HANDLES, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(true) }},
		{nfs4.FATTR4_LEASE_TIME, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint32(c.s.leaseSeconds()) }},
		{nfs4.FATTR4_RDATTR_ERROR, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Int32(int32(nfs4.NFS4_OK)) }},
		{nfs4.FATTR4_FILEHANDLE, 0, func(c *attrCtx, e *xdr.Encoder) { _ = e.Opaque(c.fh, nfs4.NFS4_FHSIZE) }},
		{nfs4.FATTR4_CASE_INSENSITIVE, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(false) }},
		{nfs4.FATTR4_CASE_PRESERVING, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(true) }},
		{nfs4.FATTR4_CHOWN_RESTRICTED, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(true) }},
		{nfs4.FATTR4_FILEID, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint64(c.obj.node.id) }},
		{nfs4.FATTR4_HOMOGENEOUS, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(true) }},
		{nfs4.FATTR4_MAXFILESIZE, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Uint64(nfs4.NFS4_MAXFILEOFF) }},
		{nfs4.FATTR4_MAXLINK, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Uint32(maxLinkCount) }},
		{nfs4.FATTR4_MAXNAME, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Uint32(maxName) }},
		{nfs4.FATTR4_MAXREAD, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint64(uint64(c.s.opts.MaxRead)) }},
		{nfs4.FATTR4_MODE, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint32(uint32(c.obj.mode)) }},
		{nfs4.FATTR4_NO_TRUNC, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Bool(true) }},
		{nfs4.FATTR4_NUMLINKS, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint32(c.obj.nlink) }},
		{nfs4.FATTR4_OWNER, 0, func(_ *attrCtx, e *xdr.Encoder) { _ = e.String(owner, 0) }},
		{nfs4.FATTR4_OWNER_GROUP, 0, func(_ *attrCtx, e *xdr.Encoder) { _ = e.String(ownerGroup, 0) }},
		{nfs4.FATTR4_SPACE_USED, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint64(c.sizeOf()) }},
		{nfs4.FATTR4_TIME_ACCESS, 0, func(c *attrCtx, e *xdr.Encoder) { encTime(e, c.obj.mtime) }},
		{nfs4.FATTR4_TIME_DELTA, 0, func(_ *attrCtx, e *xdr.Encoder) { e.Int64(0); e.Uint32(1) }},
		{nfs4.FATTR4_TIME_METADATA, 0, func(c *attrCtx, e *xdr.Encoder) { encTime(e, c.obj.mtime) }},
		{nfs4.FATTR4_TIME_MODIFY, 0, func(c *attrCtx, e *xdr.Encoder) { encTime(e, c.obj.mtime) }},
		{nfs4.FATTR4_MOUNTED_ON_FILEID, 0, func(c *attrCtx, e *xdr.Encoder) { e.Uint64(c.mountedOn) }},
		{nfs4.FATTR4_SUPPATTR_EXCLCREAT, 1, func(_ *attrCtx, e *xdr.Encoder) { _ = e.ArrayLen(0, 0) }},
	}
}

func (c *attrCtx) sizeOf() uint64 {
	if c.obj.isLink {
		if t, st := c.s.ns.readLink(c.obj.node); st == nfs4.NFS4_OK {
			return uint64(len(t))
		}
	}
	return c.obj.size
}

func encTime(e *xdr.Encoder, t time.Time) {
	e.Int64(t.Unix())
	e.Uint32(uint32(t.Nanosecond())) //nolint:gosec // Nanosecond is in [0, 1e9)
}

// supportedBitmap is the supported_attrs value for a minor version.
func supportedBitmap(minor uint32) []uint32 {
	var bm []uint32
	for _, a := range attrTable {
		if a.minMinor > minor {
			continue
		}
		setBit(&bm, a.bit)
	}
	return bm
}

func setBit(bm *[]uint32, bit uint32) {
	w := int(bit / 32)
	for len(*bm) <= w {
		*bm = append(*bm, 0)
	}
	(*bm)[w] |= 1 << (bit % 32)
}

func hasBit(bm []uint32, bit uint32) bool {
	w := int(bit / 32)
	return w < len(bm) && bm[w]&(1<<(bit%32)) != 0
}

// encodeAttrs returns the fattr4 for the attributes in request that the
// server supports. Unsupported requested attributes are left out of the
// returned mask, as RFC 7530 section 16.7 allows.
func (c *attrCtx) encodeAttrs(request []uint32) nfs4.Fattr4 {
	var mask []uint32
	var e xdr.Encoder
	for _, a := range attrTable {
		if a.minMinor > c.minor || !hasBit(request, a.bit) {
			continue
		}
		setBit(&mask, a.bit)
		a.enc(c, &e)
	}
	return nfs4.Fattr4{Attrmask: slices.Clone(mask), AttrVals: slices.Clone(e.Bytes())}
}

// changeOf derives the change attribute from the modification time and
// size, or from the entry names for a directory.
func (s *Server) changeOf(o object) uint64 {
	h := uint64(o.mtime.UnixNano()) //nolint:gosec // wraparound is fine for an opaque counter
	h = h*31 + o.size
	if o.isDir {
		if kids, st := s.ns.children(o.node); st == nfs4.NFS4_OK {
			h = h*31 + dirHash(kids)
		}
	}
	return h
}
