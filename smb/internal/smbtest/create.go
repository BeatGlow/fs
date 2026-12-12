package smbtest

import (
	"errors"
	"hash/fnv"
	"io/fs"
	"strings"
	"time"
	"unicode/utf16"
)

// CREATE and CLOSE ([MS-SMB2] 3.3.5.9 and 3.3.5.10), and the file metadata
// the other commands share.

// Access mask bits (2.2.13.1).
const (
	fileReadData        uint32 = 0x00000001 // also FILE_LIST_DIRECTORY
	fileWriteData       uint32 = 0x00000002
	fileAppendData      uint32 = 0x00000004
	fileReadEA          uint32 = 0x00000008
	fileWriteEA         uint32 = 0x00000010
	fileExecute         uint32 = 0x00000020
	fileDeleteChild     uint32 = 0x00000040
	fileReadAttributes  uint32 = 0x00000080
	fileWriteAttributes uint32 = 0x00000100
	accessDelete        uint32 = 0x00010000
	readControl         uint32 = 0x00020000
	writeDAC            uint32 = 0x00040000
	writeOwner          uint32 = 0x00080000
	synchronize         uint32 = 0x00100000
	maximumAllowed      uint32 = 0x02000000
	genericAll          uint32 = 0x10000000
	genericExecute      uint32 = 0x20000000
	genericWrite        uint32 = 0x40000000
	genericRead         uint32 = 0x80000000

	// maximalAccess is what an anonymous session may do on a share: read
	// and execute. It is the TREE_CONNECT MaximalAccess.
	maximalAccess = fileReadData | fileReadEA | fileExecute | fileReadAttributes | readControl | synchronize

	// writeAccess are the bits a read-only server refuses.
	writeAccess = fileWriteData | fileAppendData | fileWriteEA | fileDeleteChild | fileWriteAttributes |
		accessDelete | writeDAC | writeOwner | genericAll | genericWrite
)

// CreateDisposition values (2.2.13).
const (
	fileOpen     = 1
	fileCreate   = 2
	fileOpenIf   = 3
	maxDisposAll = 5 // FILE_OVERWRITE_IF
)

// CreateOptions bits (2.2.13).
const (
	fileDirectoryFile     uint32 = 0x00000001
	fileNoIntermediateBuf uint32 = 0x00000008
	fileNonDirectoryFile  uint32 = 0x00000040
	fileDeleteOnClose     uint32 = 0x00001000
	fileOpenByFileID      uint32 = 0x00002000
	fileReserveOpfilter   uint32 = 0x00100000
	fileOpenReparsePoint  uint32 = 0x00200000
)

// File attributes ([MS-FSCC] 2.6) and the symbolic link reparse tag
// ([MS-FSCC] 2.1.2.1).
const (
	attrDirectory    uint32 = 0x00000010
	attrArchive      uint32 = 0x00000020
	attrReparsePoint uint32 = 0x00000400

	reparseTagSymlink uint32 = 0xA000000C
	symlinkRelative   uint32 = 0x00000001 // SYMLINK_FLAG_RELATIVE
	symlinkErrorTag   uint32 = 0x4C4D5953 // 2.2.2.2.1 SymLinkErrorTag
)

// clusterSize is the allocation unit sizes are rounded up to.
const clusterSize = 4096

// open is an Open (3.3.1.10).
type open struct {
	persistent uint64
	volatile   uint64
	tree       *tree
	path       string // io/fs name; "." for the share root
	isDir      bool
	isLink     bool
	granted    uint32

	scan *dirScan // QUERY_DIRECTORY state
	pipe *pipe    // the srvsvc pipe of an open on IPC$; nil on disk shares
}

// fileMeta is what the server reports about a file.
type fileMeta struct {
	isDir  bool
	isLink bool
	size   int64
	mtime  time.Time
	attrs  uint32
	id     uint64
}

// meta describes the share entry at the [io/fs] name p without following a
// final symbolic link.
func (c *conn) meta(tr *tree, p string) (fileMeta, error) {
	fi, err := fs.Lstat(tr.fsys, p)
	if err != nil {
		return fileMeta{}, err
	}
	m := fileMeta{mtime: fi.ModTime()}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		m.isLink = true
		m.attrs = attrReparsePoint
		if t, err := fs.Stat(tr.fsys, p); err == nil && t.IsDir() {
			m.attrs |= attrDirectory
		}
	case fi.IsDir():
		m.isDir = true
		m.attrs = attrDirectory
	default:
		m.size = fi.Size()
		m.attrs = attrArchive
	}
	if !c.s.opts.ZeroFileIDs {
		m.id = fileID(p)
	}
	return m, nil
}

// fileID derives a file's IndexNumber from its [io/fs] name: the 64-bit
// FNV-1a hash, never 0.
func fileID(p string) uint64 {
	if p == "." {
		p = ""
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(p)) // never returns an error (hash.Hash docs)
	if v := h.Sum64(); v != 0 {
		return v
	}
	return 1
}

// times returns CreationTime, LastAccessTime, LastWriteTime and
// ChangeTime. All four come from the modification time.
func (c *conn) times(m fileMeta) [4]uint64 {
	t := fileTime(m.mtime)
	change := t
	if c.s.opts.ZeroChangeTime {
		change = 0
	}
	return [4]uint64{t, t, t, change}
}

// allocation returns AllocationSize: the size rounded up to a cluster.
func (m fileMeta) allocation() uint64 {
	return uint64((m.size + clusterSize - 1) &^ (clusterSize - 1)) //nolint:gosec // sizes are non-negative
}

// statusFor maps an [io/fs] error to an NTSTATUS.
func statusFor(err error, notFound uint32) uint32 {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return notFound
	case errors.Is(err, fs.ErrPermission):
		return StatusAccessDenied
	default:
		return StatusInternalError
	}
}

// parseName validates a CREATE file name ([MS-SMB2] 2.2.13, [MS-FSCC]
// 2.1.5) and returns its components without the "::$DATA" stream suffix,
// and as sent. An empty name is the share root and has no components.
func parseName(name string) (comps, raw []string, status uint32) {
	if name == "" {
		return nil, nil, 0
	}
	if name[0] == '\\' {
		return nil, nil, StatusInvalidParameter // the name is relative to the share
	}
	if len(utf16.Encode([]rune(name))) > 32760 {
		return nil, nil, StatusObjectNameInvalid
	}
	raw = strings.Split(name, `\`)
	for i, comp := range raw {
		base := comp
		if j := strings.IndexByte(comp, ':'); j >= 0 {
			// Only the default data stream of the last component exists.
			if i != len(raw)-1 {
				return nil, nil, StatusObjectNameInvalid
			}
			if !strings.EqualFold(comp[j:], "::$DATA") {
				return nil, nil, StatusObjectNameNotFound
			}
			base = comp[:j]
		}
		// 2.1.5.1: dot names must not be sent; 2.1.5.2: 1 to 255
		// characters without " \ / : | < > * ? or controls.
		if base == "" || base == "." || base == ".." || len(utf16.Encode([]rune(base))) > 255 {
			return nil, nil, StatusObjectNameInvalid
		}
		if strings.ContainsFunc(base, func(r rune) bool { return r < 0x20 || strings.ContainsRune(`"/|<>*?`, r) }) {
			return nil, nil, StatusObjectNameInvalid
		}
		comps = append(comps, base)
	}
	return comps, raw, 0
}

// walkResult is the outcome of resolving a CREATE path.
type walkResult struct {
	path   string // io/fs name of the last component reached
	meta   fileMeta
	status uint32 // not-found statuses, reported after the access checks

	link     bool // stopped on a symbolic link
	linkPath string
	linkAt   int // index of the link's component
}

// walk resolves comps in the share one component at a time with Lstat, so
// that a symbolic link anywhere in the path is found before it is followed.
// A final link is opened itself when openReparse is set.
func (c *conn) walk(tr *tree, comps []string, openReparse bool) walkResult {
	p := "."
	for i, comp := range comps {
		last := i == len(comps)-1
		if p == "." {
			p = comp
		} else {
			p += "/" + comp
		}
		m, err := c.meta(tr, p)
		if err != nil {
			nf := StatusObjectPathNotFound
			if last {
				nf = StatusObjectNameNotFound
			}
			return walkResult{path: p, status: statusFor(err, nf)}
		}
		if m.isLink && (!last || !openReparse) {
			return walkResult{link: true, linkPath: p, linkAt: i}
		}
		if !last && !m.isDir {
			return walkResult{path: p, status: StatusObjectPathNotFound}
		}
		if last {
			return walkResult{path: p, meta: m}
		}
	}
	m, err := c.meta(tr, ".")
	if err != nil {
		return walkResult{path: ".", status: statusFor(err, StatusObjectNameNotFound)}
	}
	return walkResult{path: ".", meta: m}
}

// linkTarget converts the content of a symbolic link (a slash-separated
// path, relative to the link's directory or, with a leading slash, to the
// share root) into the substitute name, print name and flags of [MS-FSCC]
// 2.1.2.4. An absolute target is given in the remote form
// "\??\UNC\server\share\..." that [MS-SMB2] 2.2.2.2.1 requires.
func linkTarget(tr *tree, target string) (sub, printName string, flags uint32) {
	t := strings.ReplaceAll(target, "/", `\`)
	if strings.HasPrefix(t, `\`) {
		unc := tr.server + `\` + tr.share + t
		return `\??\UNC\` + unc, `\\` + unc, 0
	}
	return t, t, symlinkRelative
}

// symlinkError builds the Symbolic Link Error Response (2.2.2.2.1).
func symlinkError(unparsed int, sub, printName string, flags uint32) []byte {
	s, p := utf16le(sub), utf16le(printName)
	b := make([]byte, 28, 28+len(s)+len(p))
	le.PutUint32(b[0:], len32(24+len(s)+len(p))) // SymLinkLength
	le.PutUint32(b[4:], symlinkErrorTag)
	le.PutUint32(b[8:], reparseTagSymlink)
	le.PutUint16(b[12:], len16(12+len(s)+len(p))) // ReparseDataLength
	le.PutUint16(b[14:], len16(unparsed))
	le.PutUint16(b[16:], 0) // SubstituteNameOffset
	le.PutUint16(b[18:], len16(len(s)))
	le.PutUint16(b[20:], len16(len(s))) // PrintNameOffset
	le.PutUint16(b[22:], len16(len(p)))
	le.PutUint32(b[24:], flags)
	b = append(b, s...)
	return append(b, p...)
}

// reparseBuffer builds the Symbolic Link Reparse Data Buffer ([MS-FSCC]
// 2.1.2.4) that FSCTL_GET_REPARSE_POINT returns.
func reparseBuffer(sub, printName string, flags uint32) []byte {
	s, p := utf16le(sub), utf16le(printName)
	b := make([]byte, 20, 20+len(s)+len(p))
	le.PutUint32(b[0:], reparseTagSymlink)
	le.PutUint16(b[4:], len16(12+len(s)+len(p)))
	le.PutUint16(b[8:], 0)
	le.PutUint16(b[10:], len16(len(s)))
	le.PutUint16(b[12:], len16(len(s)))
	le.PutUint16(b[14:], len16(len(p)))
	le.PutUint32(b[16:], flags)
	b = append(b, s...)
	return append(b, p...)
}

// grantedAccess maps a DesiredAccess onto what the share allows: generic
// rights expand as 2.2.13.1.1 lists, MAXIMUM_ALLOWED grants the maximal
// access, and FILE_EXECUTE implies FILE_READ_DATA (3.3.5.9).
func grantedAccess(desired uint32) uint32 {
	d := desired
	if d&genericRead != 0 {
		d |= fileReadData | fileReadAttributes | fileReadEA | synchronize | readControl
	}
	if d&genericExecute != 0 {
		d |= fileReadAttributes | fileExecute | synchronize | readControl
	}
	if d&maximumAllowed != 0 {
		d |= maximalAccess
	}
	if d&fileExecute != 0 {
		d |= fileReadData
	}
	return d & maximalAccess
}

// create processes CREATE (3.3.5.9) for a read-only share: only FILE_OPEN
// of an existing file or directory with read access succeeds.
func (c *conn) create(ctx *reqCtx, sess *session, tr *tree) result {
	body := ctx.body
	if !checkBody(body, 57) {
		return fail(StatusInvalidParameter)
	}
	oplock := body[3]
	desired := le.Uint32(body[24:])
	disposition := le.Uint32(body[36:])
	options := le.Uint32(body[40:])
	nameOff, nameLen := int(le.Uint16(body[44:])), int(le.Uint16(body[46:]))

	// Tree connect verification and request checks (3.3.5.9, 2.2.13).
	rawName, valid := span(ctx.msg, nameOff, nameLen)
	if !valid || nameLen%2 != 0 || (nameLen > 0 && nameOff < headerSize+56) {
		return fail(StatusInvalidParameter)
	}
	switch oplock {
	case 0x00, 0x01, 0x08, 0x09:
	case 0xFF:
		if c.dialect == Dialect202 {
			return fail(StatusInvalidParameter)
		}
	default:
		return fail(StatusInvalidParameter)
	}
	if le.Uint32(body[4:]) > 3 || disposition > maxDisposAll {
		return fail(StatusInvalidParameter)
	}
	if options&fileDirectoryFile != 0 {
		if options&fileNonDirectoryFile != 0 {
			return fail(StatusInvalidParameter)
		}
		if disposition != fileOpen && disposition != fileCreate && disposition != fileOpenIf {
			return fail(StatusInvalidParameter)
		}
	}
	if options&(fileOpenByFileID|fileReserveOpfilter) != 0 {
		return fail(StatusNotSupported)
	}

	// Path name validation, including symbolic links.
	name := fromUTF16le(rawName)
	comps, raw, status := parseName(name)
	if status != 0 {
		return fail(status)
	}
	w := c.walk(tr, comps, options&fileOpenReparsePoint != 0)
	if w.link {
		target, err := fs.ReadLink(tr.fsys, w.linkPath)
		if err != nil {
			return fail(statusFor(err, StatusObjectPathNotFound))
		}
		unparsed := 0
		if rest := raw[w.linkAt+1:]; len(rest) > 0 {
			unparsed = 2 * len(utf16.Encode([]rune(`\`+strings.Join(rest, `\`))))
		}
		sub, printName, flags := linkTarget(tr, target)
		return result{status: StatusStoppedOnSymlink, errData: symlinkError(unparsed, sub, printName, flags)}
	}

	// Create context validation: the contexts themselves are ignored.
	if _, valid := createContexts(ctx.msg, int(le.Uint32(body[48:])), int(le.Uint32(body[52:]))); !valid {
		return fail(StatusInvalidParameter)
	}

	// Open execution on a read-only object store.
	if options&fileNoIntermediateBuf != 0 {
		desired &^= fileAppendData
	}
	if desired == 0 || desired&writeAccess != 0 || options&fileDeleteOnClose != 0 || disposition != fileOpen {
		return fail(StatusAccessDenied)
	}
	if w.status != 0 {
		return fail(w.status)
	}
	m := w.meta
	isDir := m.isDir || (m.isLink && m.attrs&attrDirectory != 0)
	if options&fileDirectoryFile != 0 && !isDir {
		return fail(StatusNotADirectory)
	}
	if options&fileNonDirectoryFile != 0 && isDir {
		return fail(StatusFileIsADirectory)
	}

	o := &open{
		persistent: c.s.newID(),
		volatile:   c.s.newID(),
		tree:       tr,
		path:       w.path,
		isDir:      m.isDir,
		isLink:     m.isLink,
		granted:    grantedAccess(desired),
	}
	sess.opens[o.volatile] = o
	le.PutUint64(ctx.usedFile[0:], o.persistent)
	le.PutUint64(ctx.usedFile[8:], o.volatile)
	ctx.fileValid = true

	// Response construction (2.2.14). OplockLevel stays NONE and there are
	// no create contexts.
	b := make([]byte, 88)
	le.PutUint16(b[0:], 89)
	le.PutUint32(b[4:], 1) // FILE_OPENED
	t := c.times(m)
	for i, v := range t {
		le.PutUint64(b[8+8*i:], v)
	}
	le.PutUint64(b[40:], m.allocation())
	le.PutUint64(b[48:], uint64(m.size)) //nolint:gosec // sizes are non-negative
	le.PutUint32(b[56:], m.attrs)
	copy(b[64:80], ctx.usedFile[:])
	return ok(b)
}

// closeFile processes CLOSE (3.3.5.10).
func (c *conn) closeFile(ctx *reqCtx, sess *session) result {
	if !checkBody(ctx.body, 24) {
		return fail(StatusInvalidParameter)
	}
	fid, status := ctx.fileID(8)
	if status != 0 {
		return fail(status)
	}
	o, status := lookupOpen(sess, fid)
	if status != 0 {
		return fail(status)
	}
	tr := sess.trees[ctx.treeID]
	if tr == nil {
		return fail(StatusNetworkNameDeleted)
	}
	if c.treeDenied(tr, ctx.encrypted) {
		return fail(StatusAccessDenied) // 3.3.5.10 verifies the tree as 3.3.5.2.11 does
	}
	delete(sess.opens, o.volatile)
	c.cleanupNotifies(o)

	b := make([]byte, 60)
	le.PutUint16(b[0:], 60)
	if le.Uint16(ctx.body[2:])&0x0001 != 0 && o.pipe == nil { // SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB
		if m, err := c.meta(o.tree, o.path); err == nil {
			le.PutUint16(b[2:], 0x0001)
			t := c.times(m)
			for i, v := range t {
				le.PutUint64(b[8+8*i:], v)
			}
			le.PutUint64(b[40:], m.allocation())
			le.PutUint64(b[48:], uint64(m.size)) //nolint:gosec // sizes are non-negative
			le.PutUint32(b[56:], m.attrs)
		}
	}
	return ok(b)
}
