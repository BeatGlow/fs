package nfstest

import (
	"encoding/binary"
	"math"
	"time"

	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// Limits that FSINFO and FSSTAT report. The [io/fs.FS] has no real capacity.
const (
	v3DirPref  = 4096
	v3RtMult   = 512
	v3FsBytes  = 1 << 40
	v3FsFiles  = 1 << 20
	v3LinkMax  = maxLinkCount
	v3MaxFile  = math.MaxInt64
	v3DirEntry = 8 + 4 + 8 // fileid, name length and cookie, before the name
)

// v3ProcNames names the NFSv3 procedures, indexed by procedure number.
var v3ProcNames = [...]string{
	nfs3.NFSPROC3_NULL:        "NULL",
	nfs3.NFSPROC3_GETATTR:     "GETATTR",
	nfs3.NFSPROC3_SETATTR:     "SETATTR",
	nfs3.NFSPROC3_LOOKUP:      "LOOKUP",
	nfs3.NFSPROC3_ACCESS:      "ACCESS",
	nfs3.NFSPROC3_READLINK:    "READLINK",
	nfs3.NFSPROC3_READ:        "READ",
	nfs3.NFSPROC3_WRITE:       "WRITE",
	nfs3.NFSPROC3_CREATE:      "CREATE",
	nfs3.NFSPROC3_MKDIR:       "MKDIR",
	nfs3.NFSPROC3_SYMLINK:     "SYMLINK",
	nfs3.NFSPROC3_MKNOD:       "MKNOD",
	nfs3.NFSPROC3_REMOVE:      "REMOVE",
	nfs3.NFSPROC3_RMDIR:       "RMDIR",
	nfs3.NFSPROC3_RENAME:      "RENAME",
	nfs3.NFSPROC3_LINK:        "LINK",
	nfs3.NFSPROC3_READDIR:     "READDIR",
	nfs3.NFSPROC3_READDIRPLUS: "READDIRPLUS",
	nfs3.NFSPROC3_FSSTAT:      "FSSTAT",
	nfs3.NFSPROC3_FSINFO:      "FSINFO",
	nfs3.NFSPROC3_PATHCONF:    "PATHCONF",
	nfs3.NFSPROC3_COMMIT:      "COMMIT",
}

// rawBody is a pre-encoded procedure result.
type rawBody []byte

// MarshalXDR implements [xdr.Marshaler].
func (r rawBody) MarshalXDR(e *xdr.Encoder) error {
	e.FixedOpaque(r)
	return nil
}

// begin counts a call of the procedure key and applies the faults that stop
// it from running. It reports false when the connection must be dropped.
func (cn *conn) begin(key string) bool {
	s := cn.s
	s.mu.Lock()
	s.st.calls[key]++
	s.mu.Unlock()
	if s.faults.takeDropProc(key) {
		return false
	}
	if s.faults.takeStallProc(key) {
		<-s.done
		return false
	}
	return true
}

// finish encodes the result of a procedure into a reply.
func finish(xid uint32, m xdr.Marshaler, garbage bool) []byte {
	if garbage {
		return acceptReply(xid, acceptGarbageArgs)
	}
	body, err := nfs3.EncodeResult(m)
	if err != nil {
		return acceptReply(xid, acceptSystemErr)
	}
	return append(acceptReply(xid, acceptSuccess), body...)
}

// serveNFS3 runs a call of NFS version 3.
func (cn *conn) serveNFS3(xid, proc uint32, args []byte) (reply []byte, ok bool) {
	if int(proc) >= len(v3ProcNames) {
		return acceptReply(xid, acceptProcUnavail), true
	}
	key := "v3:" + v3ProcNames[proc]
	if !cn.begin(key) {
		return nil, false
	}
	s := cn.s
	if st, fail := s.faults.takeFailProc(key); fail {
		if m := failResult3(proc, st, nil); m != nil {
			return finish(xid, m, false), true
		}
	}
	s.mu.Lock()
	m, garbage := s.exec3(proc, args)
	s.mu.Unlock()
	return finish(xid, m, garbage), true
}

// handle3 decodes the arguments of a procedure and runs fn on them.
func handle3[T any, P interface {
	*T
	xdr.Unmarshaler
}](args []byte, fn func(*T) xdr.Marshaler) (m xdr.Marshaler, garbage bool) {
	a, err := nfs3.DecodeArgs[T, P](args)
	if err != nil {
		return nil, true
	}
	return fn(a), false
}

// exec3 executes procedure proc. The server lock is held.
func (s *Server) exec3(proc uint32, args []byte) (m xdr.Marshaler, garbage bool) {
	switch proc {
	case nfs3.NFSPROC3_NULL:
		return nil, len(args) != 0
	case nfs3.NFSPROC3_GETATTR:
		return handle3(args, s.getattr3)
	case nfs3.NFSPROC3_LOOKUP:
		return handle3(args, s.lookup3)
	case nfs3.NFSPROC3_ACCESS:
		return handle3(args, s.access3)
	case nfs3.NFSPROC3_READLINK:
		return handle3(args, s.readlink3)
	case nfs3.NFSPROC3_READ:
		return handle3(args, s.read3)
	case nfs3.NFSPROC3_READDIR:
		return handle3(args, s.readdir3)
	case nfs3.NFSPROC3_READDIRPLUS:
		return handle3(args, s.readdirplus3)
	case nfs3.NFSPROC3_FSSTAT:
		return handle3(args, s.fsstat3)
	case nfs3.NFSPROC3_FSINFO:
		return handle3(args, s.fsinfo3)
	case nfs3.NFSPROC3_PATHCONF:
		return handle3(args, s.pathconf3)
	case nfs3.NFSPROC3_SETATTR, nfs3.NFSPROC3_WRITE, nfs3.NFSPROC3_CREATE, nfs3.NFSPROC3_MKDIR,
		nfs3.NFSPROC3_SYMLINK, nfs3.NFSPROC3_MKNOD, nfs3.NFSPROC3_REMOVE, nfs3.NFSPROC3_RMDIR,
		nfs3.NFSPROC3_RENAME, nfs3.NFSPROC3_LINK, nfs3.NFSPROC3_COMMIT:
		return failResult3(proc, nfs3.NFS3ERR_ROFS, nil), false
	}
	return failResult3(proc, nfs3.NFS3ERR_NOTSUPP, nil), false
}

// failResult3 returns the failure result of procedure proc with status st,
// or nil for NULL, which has none. attr, if not nil, goes in the
// post-operation attributes of the result.
func failResult3(proc uint32, st nfs3.Nfsstat3, attr *nfs3.Fattr3) xdr.Marshaler {
	if m, ok := nfs3.ErrorResult(proc, st, attr); ok {
		return m
	}
	// The write procedures: the status and then the weak cache consistency
	// data (RFC 1813 section 3.3), always empty here, since nothing changes.
	var words int
	switch proc {
	case nfs3.NFSPROC3_SETATTR, nfs3.NFSPROC3_WRITE, nfs3.NFSPROC3_CREATE, nfs3.NFSPROC3_MKDIR,
		nfs3.NFSPROC3_SYMLINK, nfs3.NFSPROC3_MKNOD, nfs3.NFSPROC3_REMOVE, nfs3.NFSPROC3_RMDIR,
		nfs3.NFSPROC3_COMMIT:
		words = 2 // pre_op_attr and post_op_attr: both absent
	case nfs3.NFSPROC3_RENAME:
		words = 4 // two wcc_data
	case nfs3.NFSPROC3_LINK:
		words = 3 // post_op_attr of the file and one wcc_data
	default:
		return nil
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(st)) //nolint:gosec // statuses are small and positive
	return rawBody(append(b, make([]byte, 4*words)...))
}

// status3 maps an NFSv4 status from the shared namespace to NFSv3.
func status3(st nfs4.Nfsstat4) nfs3.Nfsstat3 {
	switch st {
	case nfs4.NFS4_OK:
		return nfs3.NFS3_OK
	case nfs4.NFS4ERR_NOENT:
		return nfs3.NFS3ERR_NOENT
	case nfs4.NFS4ERR_NOTDIR, nfs4.NFS4ERR_SYMLINK:
		return nfs3.NFS3ERR_NOTDIR
	case nfs4.NFS4ERR_ISDIR:
		return nfs3.NFS3ERR_ISDIR
	case nfs4.NFS4ERR_ACCESS:
		return nfs3.NFS3ERR_ACCES
	case nfs4.NFS4ERR_STALE:
		return nfs3.NFS3ERR_STALE
	case nfs4.NFS4ERR_BADHANDLE:
		return nfs3.NFS3ERR_BADHANDLE
	case nfs4.NFS4ERR_NAMETOOLONG:
		return nfs3.NFS3ERR_NAMETOOLONG
	case nfs4.NFS4ERR_INVAL, nfs4.NFS4ERR_BADNAME:
		return nfs3.NFS3ERR_INVAL
	case nfs4.NFS4ERR_ROFS:
		return nfs3.NFS3ERR_ROFS
	}
	return nfs3.NFS3ERR_IO
}

func ftype3(t nfs4.NfsFtype4) nfs3.Ftype3 {
	switch t {
	case nfs4.NF4DIR:
		return nfs3.NF3DIR
	case nfs4.NF4LNK:
		return nfs3.NF3LNK
	case nfs4.NF4FIFO:
		return nfs3.NF3FIFO
	case nfs4.NF4SOCK:
		return nfs3.NF3SOCK
	case nfs4.NF4CHR:
		return nfs3.NF3CHR
	case nfs4.NF4BLK:
		return nfs3.NF3BLK
	}
	return nfs3.NF3REG
}

// attr3 returns the fattr3 of obj, from the same source as the NFSv4
// attributes: type, mode, link count, size, fsid, file ID and times.
func (s *Server) attr3(obj object) *nfs3.Fattr3 {
	size := obj.size
	if obj.isLink {
		if t, st := s.ns.readLink(obj.node); st == nfs4.NFS4_OK {
			size = uint64(len(t))
		}
	}
	t := nfsTime3(obj.mtime)
	fsid := fsidFor(obj.node)
	return &nfs3.Fattr3{
		Type:   ftype3(obj.typ),
		Mode:   nfs3.Mode3(obj.mode),
		Nlink:  nfs3.Uint32(obj.nlink),
		Size:   nfs3.Size3(size),
		Used:   nfs3.Size3(size),
		Fsid:   nfs3.Uint64(fsid.Major<<32 | fsid.Minor),
		Fileid: nfs3.Fileid3(obj.node.id),
		Atime:  t,
		Mtime:  t,
		Ctime:  t,
	}
}

func nfsTime3(t time.Time) nfs3.Nfstime3 {
	sec := t.Unix()
	switch {
	case sec < 0:
		return nfs3.Nfstime3{}
	case sec > math.MaxUint32:
		sec = math.MaxUint32
	}
	return nfs3.Nfstime3{Seconds: nfs3.Uint32(sec), Nseconds: nfs3.Uint32(t.Nanosecond())} //nolint:gosec // sec was clamped, Nanosecond is below 1e9
}

// nodeAttr3 returns the fattr3 of n, or nil if n cannot be read.
func (s *Server) nodeAttr3(n *node) *nfs3.Fattr3 {
	obj, st := s.ns.stat(n)
	if st != nfs4.NFS4_OK {
		return nil
	}
	return s.attr3(obj)
}

// target3 resolves a file handle and describes the object. On failure it
// returns the status; the attributes, when the object is known, still come
// back for the failure result.
func (s *Server) target3(fh []byte) (obj object, attr *nfs3.Fattr3, st nfs3.Nfsstat3) {
	n, st4 := s.ns.resolve(fh)
	if st4 != nfs4.NFS4_OK {
		return obj, nil, status3(st4)
	}
	obj, st4 = s.ns.stat(n)
	if st4 != nfs4.NFS4_OK {
		return obj, nil, status3(st4)
	}
	return obj, s.attr3(obj), nfs3.NFS3_OK
}

func (s *Server) getattr3(a *nfs3.GETATTR3args) xdr.Marshaler {
	_, attr, st := s.target3(a.Object.Data)
	if st != nfs3.NFS3_OK {
		return failResult3(nfs3.NFSPROC3_GETATTR, st, nil)
	}
	return &nfs3.GETATTR3res{Status: nfs3.NFS3_OK, Resok: &nfs3.GETATTR3resok{Attributes: *attr}}
}

func (s *Server) lookup3(a *nfs3.LOOKUP3args) xdr.Marshaler {
	fail := func(st nfs3.Nfsstat3, dir *nfs3.Fattr3) xdr.Marshaler {
		return failResult3(nfs3.NFSPROC3_LOOKUP, st, dir)
	}
	dir, dirAttr, st := s.target3(a.What.Dir.Data)
	if st != nfs3.NFS3_OK {
		return fail(st, nil)
	}
	if !dir.isDir {
		return fail(nfs3.NFS3ERR_NOTDIR, dirAttr)
	}
	var child *node
	var st4 nfs4.Nfsstat4
	switch name := string(a.What.Name); name {
	case ".":
		child = dir.node
	case "..":
		child = dir.node
		if !dir.node.isExportRoot() {
			child, st4 = s.ns.dirOf(dir.node)
		}
	default:
		child, st4 = s.ns.child(dir.node, name)
	}
	if st4 != nfs4.NFS4_OK {
		return fail(status3(st4), dirAttr)
	}
	obj, st4 := s.ns.stat(child)
	if st4 != nfs4.NFS4_OK {
		return fail(status3(st4), dirAttr)
	}
	return &nfs3.LOOKUP3res{Status: nfs3.NFS3_OK, Resok: &nfs3.LOOKUP3resok{
		Object:        nfs3.NfsFh3{Data: s.ns.handle(child)},
		ObjAttributes: nfs3.PostAttr(s.attr3(obj)),
		DirAttributes: nfs3.PostAttr(dirAttr),
	}}
}

func (s *Server) access3(a *nfs3.ACCESS3args) xdr.Marshaler {
	obj, attr, st := s.target3(a.Object.Data)
	if st != nfs3.NFS3_OK {
		return failResult3(nfs3.NFSPROC3_ACCESS, st, nil)
	}
	var granted uint32
	if readable(obj.mode) {
		granted |= nfs3.ACCESS3_READ
	}
	if executable(obj.mode) {
		if obj.isDir {
			granted |= nfs3.ACCESS3_LOOKUP
		} else {
			granted |= nfs3.ACCESS3_EXECUTE
		}
	}
	return &nfs3.ACCESS3res{Status: nfs3.NFS3_OK, Resok: &nfs3.ACCESS3resok{
		ObjAttributes: nfs3.PostAttr(attr),
		Access:        a.Access & nfs3.Uint32(granted),
	}}
}

func (s *Server) readlink3(a *nfs3.READLINK3args) xdr.Marshaler {
	obj, attr, st := s.target3(a.Symlink.Data)
	if st != nfs3.NFS3_OK {
		return failResult3(nfs3.NFSPROC3_READLINK, st, nil)
	}
	if !obj.isLink {
		return failResult3(nfs3.NFSPROC3_READLINK, nfs3.NFS3ERR_INVAL, attr)
	}
	target, st4 := s.ns.readLink(obj.node)
	if st4 != nfs4.NFS4_OK {
		return failResult3(nfs3.NFSPROC3_READLINK, status3(st4), attr)
	}
	return &nfs3.READLINK3res{Status: nfs3.NFS3_OK, Resok: &nfs3.READLINK3resok{
		SymlinkAttributes: nfs3.PostAttr(attr),
		Data:              nfs3.Nfspath3(target),
	}}
}

func (s *Server) read3(a *nfs3.READ3args) xdr.Marshaler {
	fail := func(st nfs3.Nfsstat3, attr *nfs3.Fattr3) xdr.Marshaler {
		return failResult3(nfs3.NFSPROC3_READ, st, attr)
	}
	obj, attr, st := s.target3(a.File.Data)
	switch {
	case st != nfs3.NFS3_OK:
		return fail(st, nil)
	case obj.isDir:
		return fail(nfs3.NFS3ERR_ISDIR, attr)
	case !obj.regular:
		return fail(nfs3.NFS3ERR_INVAL, attr)
	case !readable(obj.mode):
		return fail(nfs3.NFS3ERR_ACCES, attr)
	}
	limit := int(min(uint32(a.Count), s.opts.MaxRead))
	data, eof, st4 := s.ns.readAt(obj.node, uint64(a.Offset), limit)
	if st4 != nfs4.NFS4_OK {
		return fail(status3(st4), attr)
	}
	return &nfs3.READ3res{Status: nfs3.NFS3_OK, Resok: &nfs3.READ3resok{
		FileAttributes: nfs3.PostAttr(attr),
		Count:          nfs3.Count3(len(data)), //nolint:gosec // at most MaxRead
		Eof:            eof,
		Data:           data,
	}}
}

func (s *Server) readdir3(a *nfs3.READDIR3args) xdr.Marshaler {
	page, attr, st := s.dirPage3(a.Dir.Data, uint64(a.Cookie), a.Cookieverf, uint32(a.Count), uint32(a.Count), false)
	if st != nfs3.NFS3_OK {
		return failResult3(nfs3.NFSPROC3_READDIR, st, attr)
	}
	return page.ReaddirRes()
}

func (s *Server) readdirplus3(a *nfs3.READDIRPLUS3args) xdr.Marshaler {
	if s.opts.NoReaddirplus {
		return failResult3(nfs3.NFSPROC3_READDIRPLUS, nfs3.NFS3ERR_NOTSUPP, nil)
	}
	page, attr, st := s.dirPage3(a.Dir.Data, uint64(a.Cookie), a.Cookieverf, uint32(a.Dircount), uint32(a.Maxcount), true)
	if st != nfs3.NFS3_OK {
		return failResult3(nfs3.NFSPROC3_READDIRPLUS, st, attr)
	}
	return page.ReaddirplusRes()
}

// dirPage3 builds one page of a directory listing. dirLimit bounds the
// bytes of names and cookies (dircount) and maxLimit the whole reply
// (count, maxcount). A cookie is the index of its entry plus 3, and the
// verifier hashes the entry names, so a directory that changed since the
// first page makes the later pages fail with NFS3ERR_BAD_COOKIE.
func (s *Server) dirPage3(fh []byte, cookie uint64, cv [nfs3.NFS3_COOKIEVERFSIZE]byte, dirLimit, maxLimit uint32, plus bool) (*nfs3.DirPage, *nfs3.Fattr3, nfs3.Nfsstat3) {
	dir, attr, st := s.target3(fh)
	switch {
	case st != nfs3.NFS3_OK:
		return nil, nil, st
	case !dir.isDir:
		return nil, attr, nfs3.NFS3ERR_NOTDIR
	case !readable(dir.mode):
		return nil, attr, nfs3.NFS3ERR_ACCES
	}
	kids, st4 := s.ns.children(dir.node)
	if st4 != nfs4.NFS4_OK {
		return nil, attr, status3(st4)
	}
	page := &nfs3.DirPage{DirAttr: attr}
	binary.BigEndian.PutUint64(page.Verf[:], dirHash(kids))
	start := 0
	if cookie != 0 {
		if cookie < 3 || cv != page.Verf || cookie-2 > uint64(len(kids)) {
			return nil, attr, nfs3.NFS3ERR_BAD_COOKIE
		}
		start = int(cookie - 2) //nolint:gosec // bounded by len(kids) above
	}

	size := func(p *nfs3.DirPage) (int, bool) {
		var m xdr.Marshaler = p.ReaddirRes()
		if plus {
			m = p.ReaddirplusRes()
		}
		b, err := nfs3.EncodeResult(m)
		return len(b), err == nil
	}
	empty := &nfs3.DirPage{DirAttr: attr, Verf: page.Verf, EOF: true}
	base, _ := size(empty)
	used := base
	dirUsed := 0
	for i := start; i < len(kids) && len(page.Entries) < s.opts.ReaddirMax; i++ {
		name := s.faults.dirEntryName(kids[i].name)
		e := nfs3.DirEntry{FileID: kids[i].node.id, Name: name, Cookie: uint64(i + 3)} //nolint:gosec // i is an index
		if plus {
			e.Attr = s.nodeAttr3(kids[i].node)
			e.Handle = s.ns.handle(kids[i].node)
		}
		with, ok := size(&nfs3.DirPage{DirAttr: attr, Verf: page.Verf, EOF: true, Entries: []nfs3.DirEntry{e}})
		if !ok {
			return nil, attr, nfs3.NFS3ERR_SERVERFAULT
		}
		esize := with - base
		dsize := v3DirEntry + len(name) + (4-len(name)%4)%4
		first := len(page.Entries) == 0
		if first && used+esize > int(maxLimit) {
			return nil, attr, nfs3.NFS3ERR_TOOSMALL
		}
		if !first && (used+esize > int(maxLimit) || dirUsed+dsize > int(dirLimit)) {
			break
		}
		used += esize
		dirUsed += dsize
		page.Entries = append(page.Entries, e)
	}
	page.EOF = start+len(page.Entries) >= len(kids)
	return page, attr, nfs3.NFS3_OK
}

func (s *Server) fsstat3(a *nfs3.FSSTAT3args) xdr.Marshaler {
	_, attr, st := s.target3(a.Fsroot.Data)
	if st != nfs3.NFS3_OK {
		return failResult3(nfs3.NFSPROC3_FSSTAT, st, nil)
	}
	return &nfs3.FSSTAT3res{Status: nfs3.NFS3_OK, Resok: &nfs3.FSSTAT3resok{
		ObjAttributes: nfs3.PostAttr(attr),
		Tbytes:        v3FsBytes,
		Fbytes:        0,
		Abytes:        0,
		Tfiles:        v3FsFiles,
		Ffiles:        0,
		Afiles:        0,
	}}
}

func (s *Server) fsinfo3(a *nfs3.FSINFO3args) xdr.Marshaler {
	_, attr, st := s.target3(a.Fsroot.Data)
	if st != nfs3.NFS3_OK {
		return failResult3(nfs3.NFSPROC3_FSINFO, st, nil)
	}
	return &nfs3.FSINFO3res{Status: nfs3.NFS3_OK, Resok: &nfs3.FSINFO3resok{
		ObjAttributes: nfs3.PostAttr(attr),
		Rtmax:         nfs3.Uint32(s.opts.MaxRead),
		Rtpref:        nfs3.Uint32(s.opts.MaxRead),
		Rtmult:        v3RtMult,
		Dtpref:        v3DirPref,
		Maxfilesize:   v3MaxFile,
		TimeDelta:     nfs3.Nfstime3{Nseconds: 1},
		Properties:    nfs3.FSF3_SYMLINK | nfs3.FSF3_HOMOGENEOUS,
	}}
}

func (s *Server) pathconf3(a *nfs3.PATHCONF3args) xdr.Marshaler {
	_, attr, st := s.target3(a.Object.Data)
	if st != nfs3.NFS3_OK {
		return failResult3(nfs3.NFSPROC3_PATHCONF, st, nil)
	}
	return &nfs3.PATHCONF3res{Status: nfs3.NFS3_OK, Resok: &nfs3.PATHCONF3resok{
		ObjAttributes:   nfs3.PostAttr(attr),
		Linkmax:         v3LinkMax,
		NameMax:         maxName,
		NoTrunc:         true,
		ChownRestricted: true,
		CasePreserving:  true,
	}}
}
