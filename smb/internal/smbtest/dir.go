package smbtest

import (
	"io/fs"
	"path"
	"strings"
)

// QUERY_DIRECTORY ([MS-SMB2] 3.3.5.18) and the directory information
// classes of [MS-FSCC] 2.4.

// Directory information classes ([MS-SMB2] 2.2.33).
const (
	classDirectory       = 0x01
	classFullDirectory   = 0x02
	classBothDirectory   = 0x03
	classNames           = 0x0C
	classIDBothDirectory = 0x25
	classIDFullDirectory = 0x26
)

// QUERY_DIRECTORY flags (2.2.33).
const (
	dirRestartScans      = 0x01
	dirReturnSingleEntry = 0x02
	dirReopen            = 0x10
)

// dirScan is an enumeration in progress on a directory open.
type dirScan struct {
	names    []string // matching entries, "." and ".." first
	pos      int
	answered bool // a response of this scan was sent
}

// dirEntryFixed returns the size of the fixed part of an entry of the class
// and whether the server returns the class.
func dirEntryFixed(class byte) (int, bool) {
	switch class {
	case classDirectory:
		return 64, true // 2.4.10
	case classFullDirectory:
		return 68, true // 2.4.15
	case classBothDirectory:
		return 94, true // 2.4.8
	case classNames:
		return 12, true // 2.4.33
	case classIDBothDirectory:
		return 104, true // 2.4.22
	case classIDFullDirectory:
		return 80, true // 2.4.24
	}
	return 0, false
}

// queryDirectory processes QUERY_DIRECTORY (3.3.5.18). Patterns may use the
// wildcards * and ?; the <, > and " wildcards of [MS-CIFS] are not
// supported. Matching is case-sensitive, like CREATE lookups.
func (c *conn) queryDirectory(ctx *reqCtx, sess *session) result {
	body := ctx.body
	if !checkBody(body, 33) {
		return fail(StatusInvalidParameter)
	}
	class, flags := body[2], body[3]
	fid, status := ctx.fileID(8)
	if status != 0 {
		return fail(status)
	}
	o, status := lookupOpen(sess, fid)
	if status != 0 {
		return fail(status)
	}
	rawPattern, valid := span(ctx.msg, int(le.Uint16(body[24:])), int(le.Uint16(body[26:])))
	if !valid || len(rawPattern)%2 != 0 {
		return fail(StatusInvalidParameter)
	}
	outLen := le.Uint32(body[28:])
	if !o.isDir {
		if flags&dirReopen != 0 {
			return fail(StatusNotSupported) // <406>
		}
		return fail(StatusInvalidParameter)
	}
	if outLen > c.s.opts.MaxTransactSize || !c.checkCharge(ctx.h, uint64(outLen)) {
		return fail(StatusInvalidParameter)
	}
	if o.granted&fileReadData == 0 { // FILE_LIST_DIRECTORY
		return fail(StatusAccessDenied)
	}
	fixed, supported := dirEntryFixed(class)
	if !supported {
		switch class {
		case 0x3C, 0x4E, 0x4F, 0x50, 0x51: // listed in 3.3.5.18
			return fail(StatusNotSupported)
		}
		return fail(StatusInvalidInfoClass)
	}

	if o.scan == nil || flags&(dirRestartScans|dirReopen) != 0 {
		pattern := fromUTF16le(rawPattern)
		if pattern == "" {
			pattern = "*"
		}
		if strings.ContainsAny(pattern, `<>"`) {
			return fail(StatusNotSupported)
		}
		scan, status := c.startScan(o, pattern)
		if status != 0 {
			return fail(status)
		}
		o.scan = scan
	}
	scan := o.scan
	if scan.pos >= len(scan.names) {
		if !scan.answered {
			scan.answered = true
			return fail(StatusNoSuchFile)
		}
		return fail(StatusNoMoreFiles)
	}
	scan.answered = true

	maxEntries := len(scan.names)
	if c.s.opts.DirBatch > 0 {
		maxEntries = c.s.opts.DirBatch
	}
	if flags&dirReturnSingleEntry != 0 {
		maxEntries = 1
	}
	var buf []byte
	prev := -1
	for n := 0; scan.pos < len(scan.names) && n < maxEntries; {
		e, ok := c.dirEntry(o, scan.names[scan.pos], class)
		if !ok {
			scan.pos++ // the entry vanished
			continue
		}
		start := 0
		if prev >= 0 {
			start = align8(len(buf))
		}
		if start+len(e) > int(outLen) {
			if n > 0 {
				break
			}
			// The first entry does not fit: [MS-FSCC] 2.4 reports
			// STATUS_INFO_LENGTH_MISMATCH when not even the fixed part
			// fits; otherwise return what fits with
			// STATUS_BUFFER_OVERFLOW (2.2) and keep the entry for the
			// next request.
			if int(outLen) < fixed {
				return fail(StatusInfoLengthMismatch)
			}
			return result{status: StatusBufferOverflow, body: dirResponse(e[:outLen])}
		}
		buf = append(buf, make([]byte, start-len(buf))...)
		if prev >= 0 {
			le.PutUint32(buf[prev:], len32(start-prev))
		}
		buf = append(buf, e...)
		prev = start
		scan.pos++
		n++
	}
	if len(buf) == 0 {
		return fail(StatusNoMoreFiles)
	}
	return ok(dirResponse(buf))
}

// dirResponse builds a QUERY_DIRECTORY response (2.2.34).
func dirResponse(data []byte) []byte {
	b := make([]byte, 8, 8+len(data))
	le.PutUint16(b[0:], 9)
	le.PutUint16(b[2:], headerSize+8)
	le.PutUint32(b[4:], len32(len(data)))
	return append(b, data...)
}

// startScan lists the directory of o and keeps the names matching pattern.
func (c *conn) startScan(o *open, pattern string) (*dirScan, uint32) {
	ents, err := fs.ReadDir(o.tree.fsys, o.path)
	if err != nil {
		return nil, statusFor(err, StatusFileClosed)
	}
	scan := &dirScan{}
	for _, n := range []string{".", ".."} {
		if matchPattern(pattern, n) {
			scan.names = append(scan.names, n)
		}
	}
	for _, e := range ents {
		if matchPattern(pattern, e.Name()) {
			scan.names = append(scan.names, e.Name())
		}
	}
	return scan, 0
}

// matchPattern reports whether name matches pattern, where * matches any
// run of characters and ? any one character.
func matchPattern(pattern, name string) bool {
	p, n := []rune(pattern), []rune(name)
	// Iterative wildcard match with backtracking to the last *.
	pi, ni, star, mark := 0, 0, -1, 0
	for ni < len(n) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == n[ni]):
			pi++
			ni++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ni
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			ni = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// dirEntry encodes one entry of the class for the child name of o's
// directory ("." and ".." included). ok is false if the entry is gone.
func (c *conn) dirEntry(o *open, name string, class byte) ([]byte, bool) {
	p := path.Join(o.path, name)
	switch name {
	case ".":
		p = o.path
	case "..":
		p = path.Dir(o.path)
	}
	m, err := c.meta(o.tree, p)
	if err != nil {
		return nil, false
	}
	n := utf16le(name)
	if class == classNames {
		e := make([]byte, 12, 12+len(n))
		le.PutUint32(e[8:], len32(len(n)))
		return append(e, n...), true
	}
	fixed, _ := dirEntryFixed(class)
	e := make([]byte, fixed, fixed+len(n))
	t := c.times(m)
	for i, v := range t {
		le.PutUint64(e[8+8*i:], v)
	}
	le.PutUint64(e[40:], uint64(m.size)) //nolint:gosec // sizes are non-negative
	le.PutUint64(e[48:], m.allocation())
	le.PutUint32(e[56:], m.attrs)
	le.PutUint32(e[60:], len32(len(n)))
	if class != classDirectory {
		// EaSize carries the reparse tag for reparse points (2.4.22).
		if m.attrs&attrReparsePoint != 0 {
			le.PutUint32(e[64:], reparseTagSymlink)
		}
	}
	switch class {
	case classIDFullDirectory:
		le.PutUint64(e[72:], m.id)
	case classIDBothDirectory:
		le.PutUint64(e[96:], m.id)
	}
	// ShortNameLength stays 0: the server has no 8.3 names.
	return append(e, n...), true
}
