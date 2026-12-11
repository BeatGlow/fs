package nfstest

import (
	"encoding/binary"
	"hash/fnv"

	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// holeMin is the shortest run of zero bytes that READ_PLUS and SEEK treat as
// a hole. The [fs.FS] has no notion of sparse files, so zeros stand in for it.
const holeMin = 512

// readHeadroom is what a session's maxresponsesize must leave for the
// SEQUENCE, PUTFH and READ headers around the data.
const readHeadroom = 256

// readPrep validates the current filehandle and stateid of a READ-like
// operation and returns the file and how many bytes may be returned.
func (c *cctx) readPrep(sid nfs4.Stateid4, count uint32) (obj object, limit int, st nfs4.Nfsstat4) {
	if c.cur == nil {
		return obj, 0, nfs4.NFS4ERR_NOFILEHANDLE
	}
	if c.s.faults.inGrace(c.s.opts.Clock()) {
		return obj, 0, nfs4.NFS4ERR_GRACE
	}
	obj, st = c.s.ns.stat(c.cur)
	if st != nfs4.NFS4_OK {
		return obj, 0, st
	}
	if !obj.regular {
		if obj.isLink {
			return obj, 0, nfs4.NFS4ERR_SYMLINK
		}
		return obj, 0, c.wrongType(obj, nfs4.NFS4ERR_INVAL)
	}
	if !isAnonymous(sid) && !isBypass(sid) {
		if c.s.faults.takeExpired() {
			return obj, 0, nfs4.NFS4ERR_EXPIRED
		}
		o, st := c.s.lookupOpen(c.minor, sid)
		if st != nfs4.NFS4_OK {
			return obj, 0, st
		}
		if o.node != c.cur || o.access&nfs4.OPEN4_SHARE_ACCESS_READ == 0 || (c.minor == 0 && !o.confirmed) {
			return obj, 0, nfs4.NFS4ERR_BAD_STATEID
		}
		c.s.renew(o.client, c.s.opts.Clock())
	}
	if !readable(obj.mode) {
		return obj, 0, nfs4.NFS4ERR_ACCESS
	}
	limit = int(min(count, c.s.opts.MaxRead))
	if c.sess != nil {
		limit = min(limit, max(int(c.sess.fore.Maxresponsesize)-readHeadroom, 0))
	}
	return obj, limit, nfs4.NFS4_OK
}

func (c *cctx) opRead(a *nfs4.READ4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	_, limit, st := c.readPrep(a.Stateid, uint32(a.Count))
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_READ, st)
	}
	data, eof, st := c.s.ns.readAt(c.cur, uint64(a.Offset), limit)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_READ, st)
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_READ, Opread: &nfs4.READ4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.READ4resok{Eof: eof, Data: data},
	}}, nfs4.NFS4_OK
}

// segment is a run of data or of a hole.
type segment struct {
	hole bool
	off  uint64
	data []byte // nil for a hole
	n    uint64
}

// segments splits data, which starts at file offset base, into data and
// hole runs. A run of at least holeMin zero bytes is a hole.
func segments(data []byte, base uint64) []segment {
	var segs []segment
	start := 0
	flush := func(end int, hole bool) {
		if end > start {
			s := segment{hole: hole, off: base + uint64(start), n: uint64(end - start)} //nolint:gosec // start and end are slice indexes
			if !hole {
				s.data = data[start:end]
			}
			segs = append(segs, s)
		}
		start = end
	}
	for i := 0; i < len(data); {
		if data[i] != 0 {
			i++
			continue
		}
		j := i
		for j < len(data) && data[j] == 0 {
			j++
		}
		if j-i >= holeMin {
			flush(i, false)
			flush(j, true)
		}
		i = j
	}
	flush(len(data), false)
	return segs
}

func (c *cctx) opReadPlus(a *nfs4.READPLUS4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	_, limit, st := c.readPrep(a.Stateid, uint32(a.Count))
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_READ_PLUS, st)
	}
	data, eof, st := c.s.ns.readAt(c.cur, uint64(a.Offset), limit)
	if st != nfs4.NFS4_OK {
		return c.fail(nfs4.OP_READ_PLUS, st)
	}
	res := &nfs4.ReadPlusRes4{Eof: eof}
	for _, sg := range segments(data, uint64(a.Offset)) {
		if sg.hole {
			res.Contents = append(res.Contents, nfs4.ReadPlusContent{
				Content: nfs4.NFS4_CONTENT_HOLE,
				Hole:    &nfs4.DataInfo4{Offset: nfs4.Offset4(sg.off), Length: nfs4.Length4(sg.n)},
			})
			continue
		}
		res.Contents = append(res.Contents, nfs4.ReadPlusContent{
			Content: nfs4.NFS4_CONTENT_DATA,
			Data:    &nfs4.Data4{Offset: nfs4.Offset4(sg.off), Data: sg.data},
		})
	}
	return nfs4.NfsResop4{Resop: nfs4.OP_READ_PLUS, OpreadPlus: &nfs4.READPLUS4res{Status: nfs4.NFS4_OK, Resok4: res}}, nfs4.NFS4_OK
}

func (c *cctx) opSeek(a *nfs4.SEEK4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	failSeek := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_SEEK, st) }
	obj, _, st := c.readPrep(a.Stateid, 0)
	if st != nfs4.NFS4_OK {
		return failSeek(st)
	}
	if a.What != nfs4.NFS4_CONTENT_DATA && a.What != nfs4.NFS4_CONTENT_HOLE {
		return failSeek(nfs4.NFS4ERR_UNION_NOTSUPP)
	}
	off := uint64(a.Offset)
	if off >= obj.size {
		return failSeek(nfs4.NFS4ERR_NXIO)
	}
	data, _, st := c.s.ns.readAt(c.cur, 0, int(obj.size)) //nolint:gosec // test files are small
	if st != nfs4.NFS4_OK {
		return failSeek(st)
	}
	want := a.What == nfs4.NFS4_CONTENT_HOLE
	for _, sg := range segments(data, 0) {
		if sg.off+sg.n <= off || sg.hole != want {
			continue
		}
		return seekReply(max(sg.off, off), false), nfs4.NFS4_OK
	}
	if !want {
		return failSeek(nfs4.NFS4ERR_NXIO) // no data at or after offset
	}
	return seekReply(obj.size, true), nfs4.NFS4_OK // the implicit hole at end of file
}

func seekReply(off uint64, eof bool) nfs4.NfsResop4 {
	return nfs4.NfsResop4{Resop: nfs4.OP_SEEK, Opseek: &nfs4.SEEK4res{
		SaStatus: nfs4.NFS4_OK,
		Resok4:   &nfs4.SeekRes4{Eof: eof, Offset: nfs4.Offset4(off)},
	}}
}

// dirHash summarizes the entry names of a directory. READDIR uses it as the
// cookie verifier and the change attribute of a directory uses it too, so a
// directory that gains or loses an entry is detected.
func dirHash(kids []dirChild) uint64 {
	h := fnv.New64a()
	for _, k := range kids {
		_, _ = h.Write([]byte(k.name))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum64() | 1
}

func (c *cctx) opReadDir(a *nfs4.READDIR4args) (nfs4.NfsResop4, nfs4.Nfsstat4) {
	failDir := func(st nfs4.Nfsstat4) (nfs4.NfsResop4, nfs4.Nfsstat4) { return c.fail(nfs4.OP_READDIR, st) }
	if c.cur == nil {
		return failDir(nfs4.NFS4ERR_NOFILEHANDLE)
	}
	obj, st := c.s.ns.stat(c.cur)
	if st != nfs4.NFS4_OK {
		return failDir(st)
	}
	if !obj.isDir {
		return failDir(nfs4.NFS4ERR_NOTDIR)
	}
	if !readable(obj.mode) {
		return failDir(nfs4.NFS4ERR_ACCESS)
	}
	kids, st := c.s.ns.children(c.cur)
	if st != nfs4.NFS4_OK {
		return failDir(st)
	}
	var verf nfs4.Verifier4
	binary.BigEndian.PutUint64(verf[:], dirHash(kids))
	start := 0
	if a.Cookie != 0 {
		switch {
		case a.Cookie < 3:
			return failDir(nfs4.NFS4ERR_BAD_COOKIE)
		case a.Cookieverf != verf:
			return failDir(nfs4.NFS4ERR_NOT_SAME)
		case uint64(a.Cookie)-2 > uint64(len(kids)):
			return failDir(nfs4.NFS4ERR_BAD_COOKIE)
		}
		start = int(a.Cookie) - 2 //nolint:gosec // bounded by len(kids) above
	}

	const resHeader = 8 + 4 + 4 // verifier, list head marker, eof
	room := int(a.Maxcount) - resHeader
	dirRoom := int(a.Dircount)
	var first, last *nfs4.Entry4
	n := 0
	for i := start; i < len(kids) && n < c.s.opts.ReaddirMax; i++ {
		fa, st := c.s.attrs(c.minor, kids[i].node, a.AttrRequest)
		if st != nfs4.NFS4_OK {
			if !hasBit(a.AttrRequest, nfs4.FATTR4_RDATTR_ERROR) {
				return failDir(st)
			}
			fa = rdattrError(st)
		}
		name := c.s.faults.dirEntryName(kids[i].name)
		e := &nfs4.Entry4{Cookie: nfs4.NfsCookie4(i + 3), Name: nfs4.Component4(name), Attrs: fa}
		var enc xdr.Encoder
		if err := e.MarshalXDR(&enc); err != nil {
			return failDir(nfs4.NFS4ERR_SERVERFAULT)
		}
		dsize := 8 + 4 + len(name) + (4-len(name)%4)%4
		if n > 0 && (enc.Len() > room || dsize > dirRoom) {
			break
		}
		if n == 0 && enc.Len() > room {
			return failDir(nfs4.NFS4ERR_TOOSMALL)
		}
		room -= enc.Len()
		dirRoom -= dsize
		if last == nil {
			first = e
		} else {
			last.Nextentry = e
		}
		last = e
		n++
	}
	eof := start+n >= len(kids)
	return nfs4.NfsResop4{Resop: nfs4.OP_READDIR, Opreaddir: &nfs4.READDIR4res{
		Status: nfs4.NFS4_OK,
		Resok4: &nfs4.READDIR4resok{Cookieverf: verf, Reply: nfs4.Dirlist4{Entries: first, Eof: eof}},
	}}, nfs4.NFS4_OK
}

// rdattrError is the attribute set of a READDIR entry whose attributes could
// not be read: only rdattr_error, holding the error.
func rdattrError(st nfs4.Nfsstat4) nfs4.Fattr4 {
	var mask []uint32
	setBit(&mask, nfs4.FATTR4_RDATTR_ERROR)
	var e xdr.Encoder
	e.Int32(int32(st))
	return nfs4.Fattr4{Attrmask: mask, AttrVals: e.Bytes()}
}
