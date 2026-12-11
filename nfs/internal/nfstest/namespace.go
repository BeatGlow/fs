package nfstest

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

const (
	fhMagic   = "nfst"
	fhSize    = 16
	maxName   = 255
	dirSize   = 4096
	pseudoKey = "p:"
	exportKey = "e:"
)

// node is a named object the server has handed a filehandle for. A pseudo
// node is a directory of the synthetic tree that leads to the export; every
// other node is a path inside the exported [fs.FS].
type node struct {
	id     uint64
	pseudo bool
	path   string // pseudo: slash-joined components ("" is the pseudo root); export: fs.FS path
	parent *node  // nil for the topmost node
	depth  int    // pseudo: number of components
}

// isExportRoot reports whether n is the root of the exported tree.
func (n *node) isExportRoot() bool { return !n.pseudo && n.path == "." }

// namespace maps paths to filehandles and back. Methods need the server lock.
type namespace struct {
	boot     uint32
	root     fs.FS
	comps    []string // pseudo path components leading to the export
	byKey    map[string]*node
	byID     map[uint64]*node
	next     uint64
	started  time.Time
	pseudoRt *node // topmost node: pseudo root, or the export root if comps is empty
	exportRt *node
}

func newNamespace(root fs.FS, export string, boot uint32, now time.Time) *namespace {
	ns := &namespace{
		boot:    boot,
		root:    root,
		byKey:   make(map[string]*node),
		byID:    make(map[uint64]*node),
		next:    2,
		started: now,
	}
	for _, c := range strings.Split(strings.Trim(path.Clean("/"+export), "/"), "/") {
		if c != "" {
			ns.comps = append(ns.comps, c)
		}
	}
	ns.exportRt = ns.intern(false, ".", nil, 0)
	ns.pseudoRt = ns.exportRt
	if len(ns.comps) > 0 {
		ns.pseudoRt = ns.intern(true, "", nil, 0)
		parent := ns.pseudoRt
		for i := 1; i <= len(ns.comps); i++ {
			if i == len(ns.comps) {
				ns.exportRt.parent = parent
				break
			}
			parent = ns.intern(true, strings.Join(ns.comps[:i], "/"), parent, i)
		}
	}
	return ns
}

// intern returns the node for a path, creating it with a fresh ID the first time.
func (ns *namespace) intern(pseudo bool, p string, parent *node, depth int) *node {
	key := exportKey + p
	if pseudo {
		key = pseudoKey + p
	}
	if n, ok := ns.byKey[key]; ok {
		return n
	}
	n := &node{id: ns.next, pseudo: pseudo, path: p, parent: parent, depth: depth}
	ns.next++
	ns.byKey[key] = n
	ns.byID[n.id] = n
	return n
}

// handle encodes n's filehandle: magic, boot instance and node ID.
func (ns *namespace) handle(n *node) []byte {
	fh := make([]byte, fhSize)
	copy(fh, fhMagic)
	binary.BigEndian.PutUint32(fh[4:], ns.boot)
	binary.BigEndian.PutUint64(fh[8:], n.id)
	return fh
}

// resolve maps a filehandle to its node. A malformed handle is BADHANDLE; a
// well-formed handle for an unknown node, or for an object that no longer
// exists in the [fs.FS], is STALE.
func (ns *namespace) resolve(fh []byte) (*node, nfs4.Nfsstat4) {
	if len(fh) != fhSize || string(fh[:4]) != fhMagic {
		return nil, nfs4.NFS4ERR_BADHANDLE
	}
	if binary.BigEndian.Uint32(fh[4:]) != ns.boot {
		return nil, nfs4.NFS4ERR_STALE
	}
	n, ok := ns.byID[binary.BigEndian.Uint64(fh[8:])]
	if !ok {
		return nil, nfs4.NFS4ERR_STALE
	}
	if !n.pseudo {
		if _, err := fs.Lstat(ns.root, n.path); err != nil {
			return nil, nfs4.NFS4ERR_STALE
		}
	}
	return n, nfs4.NFS4_OK
}

// checkName validates a single path component the way LOOKUP does.
func checkName(name string) nfs4.Nfsstat4 {
	switch {
	case name == "":
		return nfs4.NFS4ERR_INVAL
	case !utf8.ValidString(name):
		return nfs4.NFS4ERR_INVAL
	case len(name) > maxName:
		return nfs4.NFS4ERR_NAMETOOLONG
	case strings.ContainsAny(name, "/\x00"):
		return nfs4.NFS4ERR_BADNAME
	}
	return nfs4.NFS4_OK
}

// child looks name up in directory n.
func (ns *namespace) child(n *node, name string) (*node, nfs4.Nfsstat4) {
	if st := checkName(name); st != nfs4.NFS4_OK {
		return nil, st
	}
	if n.pseudo {
		if n.depth < len(ns.comps) && ns.comps[n.depth] == name {
			if n.depth+1 == len(ns.comps) {
				return ns.exportRt, nfs4.NFS4_OK
			}
			return ns.intern(true, strings.Join(ns.comps[:n.depth+1], "/"), n, n.depth+1), nfs4.NFS4_OK
		}
		return nil, nfs4.NFS4ERR_NOENT
	}
	info, err := fs.Lstat(ns.root, n.path)
	if err != nil {
		return nil, nfs4.NFS4ERR_STALE
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return nil, nfs4.NFS4ERR_SYMLINK
	case !info.IsDir():
		return nil, nfs4.NFS4ERR_NOTDIR
	}
	if name == "." || name == ".." {
		return nil, nfs4.NFS4ERR_NOENT // NFSv4 gives these names no meaning
	}
	p := path.Join(n.path, name)
	if _, err := fs.Lstat(ns.root, p); err != nil {
		return nil, fsErrStatus(err)
	}
	return ns.intern(false, p, n, 0), nfs4.NFS4_OK
}

// parentOf implements LOOKUPP: the directory above directory n. The topmost
// node has no parent.
func (ns *namespace) parentOf(n *node) (*node, nfs4.Nfsstat4) {
	if !n.pseudo {
		info, err := fs.Lstat(ns.root, n.path)
		if err != nil {
			return nil, nfs4.NFS4ERR_STALE
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
			return nil, nfs4.NFS4ERR_NOTDIR
		}
	}
	return ns.dirOf(n)
}

// dirOf returns the directory that holds n, whatever n is.
func (ns *namespace) dirOf(n *node) (*node, nfs4.Nfsstat4) {
	if !n.pseudo && n.path != "." {
		return ns.intern(false, path.Dir(n.path), nil, 0), nfs4.NFS4_OK
	}
	if n.parent == nil {
		return nil, nfs4.NFS4ERR_NOENT
	}
	return n.parent, nfs4.NFS4_OK
}

// fsErrStatus maps a file system error to an NFS status.
func fsErrStatus(err error) nfs4.Nfsstat4 {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nfs4.NFS4ERR_NOENT
	case errors.Is(err, fs.ErrPermission):
		return nfs4.NFS4ERR_ACCESS
	case errors.Is(err, fs.ErrInvalid):
		return nfs4.NFS4ERR_INVAL
	}
	return nfs4.NFS4ERR_IO
}

// object describes what GETATTR reports about a node.
type object struct {
	node    *node
	typ     nfs4.NfsFtype4
	mode    fs.FileMode // permission bits
	size    uint64
	mtime   time.Time
	nlink   uint32
	isDir   bool
	isLink  bool
	regular bool
}

func ftypeOf(m fs.FileMode) nfs4.NfsFtype4 {
	switch {
	case m.IsDir():
		return nfs4.NF4DIR
	case m&fs.ModeSymlink != 0:
		return nfs4.NF4LNK
	case m&fs.ModeNamedPipe != 0:
		return nfs4.NF4FIFO
	case m&fs.ModeSocket != 0:
		return nfs4.NF4SOCK
	case m&fs.ModeCharDevice != 0:
		return nfs4.NF4CHR
	case m&fs.ModeDevice != 0:
		return nfs4.NF4BLK
	}
	return nfs4.NF4REG
}

// stat describes n. A pseudo node is a read-only directory.
func (ns *namespace) stat(n *node) (object, nfs4.Nfsstat4) {
	if n.pseudo {
		return object{node: n, typ: nfs4.NF4DIR, mode: 0o555, size: dirSize, mtime: ns.started, nlink: 3, isDir: true}, nfs4.NFS4_OK
	}
	info, err := fs.Lstat(ns.root, n.path)
	if err != nil {
		return object{}, nfs4.NFS4ERR_STALE
	}
	return ns.objectOf(n, info), nfs4.NFS4_OK
}

func (ns *namespace) objectOf(n *node, info fs.FileInfo) object {
	m := info.Mode()
	o := object{
		node:  n,
		typ:   ftypeOf(m),
		mode:  m.Perm(),
		size:  uint64(max(info.Size(), 0)),
		mtime: info.ModTime(),
		nlink: 1,
	}
	if o.mtime.IsZero() {
		o.mtime = time.Unix(0, 0)
	}
	switch o.typ {
	case nfs4.NF4DIR:
		o.isDir = true
		o.nlink = 2
		o.size = dirSize
		if o.mode == 0 {
			o.mode = 0o755
		}
	case nfs4.NF4LNK:
		o.isLink = true
		if o.mode == 0 {
			o.mode = 0o777
		}
	case nfs4.NF4REG:
		o.regular = true
		if o.mode == 0 {
			o.mode = 0o644
		}
	}
	return o
}

// children lists the entries of directory n in a stable order.
func (ns *namespace) children(n *node) ([]dirChild, nfs4.Nfsstat4) {
	if n.pseudo {
		child, _ := ns.child(n, ns.comps[n.depth])
		return []dirChild{{name: ns.comps[n.depth], node: child}}, nfs4.NFS4_OK
	}
	info, err := fs.Lstat(ns.root, n.path)
	if err != nil {
		return nil, nfs4.NFS4ERR_STALE
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, nfs4.NFS4ERR_SYMLINK
	}
	if !info.IsDir() {
		return nil, nfs4.NFS4ERR_NOTDIR
	}
	ents, err := fs.ReadDir(ns.root, n.path)
	if err != nil {
		return nil, fsErrStatus(err)
	}
	out := make([]dirChild, 0, len(ents))
	for _, e := range ents {
		out = append(out, dirChild{name: e.Name(), node: ns.intern(false, path.Join(n.path, e.Name()), n, 0)})
	}
	return out, nfs4.NFS4_OK
}

type dirChild struct {
	name string
	node *node
}

// readLink returns the target of the symlink at n.
func (ns *namespace) readLink(n *node) (string, nfs4.Nfsstat4) {
	if n.pseudo {
		return "", nfs4.NFS4ERR_INVAL
	}
	info, err := fs.Lstat(ns.root, n.path)
	if err != nil {
		return "", nfs4.NFS4ERR_STALE
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return "", nfs4.NFS4ERR_INVAL
	}
	target, err := fs.ReadLink(ns.root, n.path)
	if err != nil {
		return "", nfs4.NFS4ERR_IO
	}
	return target, nfs4.NFS4_OK
}

// readAt reads up to n bytes at off from the regular file at nd.
// eof is true when the read reaches the end of the file.
func (ns *namespace) readAt(nd *node, off uint64, n int) (data []byte, eof bool, st nfs4.Nfsstat4) {
	f, err := ns.root.Open(nd.path)
	if err != nil {
		return nil, false, fsErrStatus(err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, false, nfs4.NFS4ERR_IO
	}
	size := uint64(max(info.Size(), 0))
	if off >= size {
		return nil, true, nfs4.NFS4_OK
	}
	n = int(min(uint64(n), size-off)) //nolint:gosec // n is a non-negative int from the caller
	buf := make([]byte, n)
	if ra, ok := f.(io.ReaderAt); ok {
		got, err := ra.ReadAt(buf, int64(off)) //nolint:gosec // off < size <= MaxInt64
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, false, nfs4.NFS4ERR_IO
		}
		buf = buf[:got]
	} else {
		if _, err := io.CopyN(io.Discard, f, int64(off)); err != nil { //nolint:gosec // off < size
			return nil, false, nfs4.NFS4ERR_IO
		}
		got, err := io.ReadFull(f, buf)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return nil, false, nfs4.NFS4ERR_IO
		}
		buf = buf[:got]
	}
	return buf, off+uint64(len(buf)) >= size, nfs4.NFS4_OK
}
