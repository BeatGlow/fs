package smbtest

import (
	"errors"
	"unicode/utf16"
)

// NDR ([C706] chapter 14) for the srvsvc NetrShareEnum call ([MS-SRVS]
// 3.1.4.8), little-endian only. The server reads the request's input
// parameters and writes the response's output parameters with the
// SHARE_INFO_1_CONTAINER of [MS-SRVS] 2.2.4.33.

// Share types ([MS-SRVS] 2.2.2.4) for ShareInfo.Type.
const (
	STypeDiskTree  uint32 = 0x00000000 // STYPE_DISKTREE
	STypePrintQ    uint32 = 0x00000001 // STYPE_PRINTQ
	STypeDevice    uint32 = 0x00000002 // STYPE_DEVICE
	STypeIPC       uint32 = 0x00000003 // STYPE_IPC
	STypeTemporary uint32 = 0x40000000 // STYPE_TEMPORARY
	STypeSpecial   uint32 = 0x80000000 // STYPE_SPECIAL
)

// ShareInfo is one entry of the share list that NetrShareEnum returns at
// level 1 (SHARE_INFO_1, [MS-SRVS] 2.2.4.23).
type ShareInfo struct {
	// Name is shi1_netname.
	Name string

	// Type is shi1_type: one of [STypeDiskTree], [STypePrintQ], [STypeDevice]
	// and [STypeIPC], optionally combined with [STypeSpecial] and
	// STypeTemporary. The server sends it unchecked.
	Type uint32

	// Remark is shi1_remark. An empty remark is sent as an empty string,
	// not as a null pointer.
	Remark string
}

// Win32 error codes ([MS-ERREF] 2.2) that NetrShareEnum returns.
const (
	errorInvalidLevel uint32 = 0x0000007C // ERROR_INVALID_LEVEL
)

// errBadStub reports stub data that is not a valid NDR encoding of the
// operation's input parameters.
var errBadStub = errors.New("smbtest: bad NDR stub data")

// firstReferent is the first referent ID of the output stream. [C706]
// 14.3.11.1 only requires the IDs of new referents to be distinct and
// non-zero; the server counts up from here in steps of 4.
const firstReferent = 0x00020000

// ndrWriter builds an NDR octet stream. Alignment is relative to the start
// of the stream, which is the start of the stub data.
type ndrWriter struct {
	b   []byte
	ref uint32 // the last referent ID handed out
}

// align pads the stream with zeros to a multiple of n (14.2.2).
func (w *ndrWriter) align(n int) {
	for len(w.b)%n != 0 {
		w.b = append(w.b, 0)
	}
}

// u32 writes an unsigned long (14.2.5), 4-aligned.
func (w *ndrWriter) u32(v uint32) {
	w.align(4)
	w.b = le.AppendUint32(w.b, v)
}

// pointer writes an embedded or top-level full or unique pointer (14.3.11.1,
// 14.3.12.1): a fresh referent ID, or 0 for a null pointer. The caller
// writes the referent itself where it belongs.
func (w *ndrWriter) pointer(nonNull bool) {
	if !nonNull {
		w.u32(0)
		return
	}
	if w.ref == 0 {
		w.ref = firstReferent
	} else {
		w.ref += 4
	}
	w.u32(w.ref)
}

// wstring writes a conformant and varying string of wchar_t (14.3.4.2):
// maximum count, offset 0 and actual count, each counting the terminator,
// then the UTF-16LE characters and the terminator.
func (w *ndrWriter) wstring(s string) {
	u := utf16.Encode([]rune(s))
	n := len32(len(u) + 1)
	w.u32(n)
	w.u32(0)
	w.u32(n)
	for _, c := range u {
		w.b = le.AppendUint16(w.b, c)
	}
	w.b = append(w.b, 0, 0)
}

// ndrReader reads an NDR octet stream. Every read fails with errBadStub
// once the stream is exhausted.
type ndrReader struct {
	b   []byte
	off int
	err error
}

// align skips to the next multiple of n.
func (r *ndrReader) align(n int) {
	if r.err != nil {
		return
	}
	if p := (r.off + n - 1) / n * n; p <= len(r.b) {
		r.off = p
		return
	}
	r.err = errBadStub
}

// left returns the number of unread bytes.
func (r *ndrReader) left() uint64 {
	return uint64(len(r.b) - r.off) //nolint:gosec // off never passes len(b)
}

// u32 reads an unsigned long, 4-aligned.
func (r *ndrReader) u32() uint32 {
	r.align(4)
	if r.err != nil || len(r.b)-r.off < 4 {
		r.err = errBadStub
		return 0
	}
	v := le.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

// wstring reads a conformant and varying wchar_t string (14.3.4.2). The
// offset and actual count must lie inside the maximum count, and the
// characters inside the stream.
func (r *ndrReader) wstring() string {
	maxCount, offset, actual := r.u32(), r.u32(), r.u32()
	if r.err != nil {
		return ""
	}
	if uint64(offset)+uint64(actual) > uint64(maxCount) || uint64(actual)*2 > r.left() {
		r.err = errBadStub
		return ""
	}
	u := make([]uint16, actual)
	for i := range u {
		u[i] = le.Uint16(r.b[r.off+2*i:])
	}
	r.off += 2 * int(actual)
	if len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return string(utf16.Decode(u))
}

// shareEnumRequest holds the input parameters of NetrShareEnum.
type shareEnumRequest struct {
	serverName    string
	hasServerName bool
	level         uint32
	prefMaxLen    uint32
	hasResume     bool   // ResumeHandle is not a null pointer
	resume        uint32 // *ResumeHandle
}

// decodeShareEnum reads the NetrShareEnum input parameters ([MS-SRVS]
// 3.1.4.8), in order:
//
//	[in, string, unique] SRVSVC_HANDLE ServerName
//	[in, out] LPSHARE_ENUM_STRUCT InfoStruct   (a reference pointer)
//	[in] DWORD PreferedMaximumLength
//	[in, out, unique] DWORD* ResumeHandle
//
// InfoStruct is a SHARE_ENUM_STRUCT (2.2.4.38): Level, then the
// non-encapsulated SHARE_ENUM_UNION, whose discriminant is sent again
// (14.3.8) and must equal Level, followed by the arm, a unique pointer to
// a container (2.2.4.32 to 2.2.4.37) whose referent comes after the
// structure (14.3.12.3). Every container is EntriesRead and a pointer to
// the entries; the server decodes the entries of a level 1 container and
// rejects entries sent for any other level, which a client never sends.
func decodeShareEnum(stub []byte) (shareEnumRequest, error) {
	r := &ndrReader{b: stub}
	var q shareEnumRequest
	if r.u32() != 0 {
		q.hasServerName = true
		q.serverName = r.wstring()
	}
	q.level = r.u32()
	tag := r.u32()
	arm := r.u32()
	if r.err == nil && tag != q.level {
		return q, errBadStub
	}
	if arm != 0 {
		entries := r.u32()
		if buf := r.u32(); buf != 0 {
			if q.level != 1 {
				return q, errBadStub
			}
			decodeShareInfo1(r, entries)
		}
	}
	q.prefMaxLen = r.u32()
	if r.u32() != 0 {
		q.hasResume = true
		q.resume = r.u32()
	}
	if r.err != nil {
		return q, r.err
	}
	return q, nil
}

// decodeShareInfo1 reads the referent of a SHARE_INFO_1_CONTAINER's
// Buffer: a conformant array of entries SHARE_INFO_1 whose maximum count
// must be entries ([size_is(EntriesRead)]), then the deferred strings of
// each entry in order. The strings are discarded.
func decodeShareInfo1(r *ndrReader, entries uint32) {
	n := r.u32()
	if r.err != nil {
		return
	}
	// Each element is 12 bytes, which bounds n before anything is
	// allocated.
	if n != entries || uint64(n)*12 > r.left() {
		r.err = errBadStub
		return
	}
	ptrs := make([]bool, 0, 2*n)
	for range n {
		name := r.u32()
		r.u32() // shi1_type
		remark := r.u32()
		ptrs = append(ptrs, name != 0, remark != 0)
	}
	for _, p := range ptrs {
		if p {
			r.wstring()
		}
	}
}

// encodeShareEnum writes the NetrShareEnum output parameters and return
// value:
//
//	[in, out] LPSHARE_ENUM_STRUCT InfoStruct
//	[out] DWORD* TotalEntries                  (a reference pointer)
//	[in, out, unique] DWORD* ResumeHandle
//	NET_API_STATUS
//
// For level 1 InfoStruct holds a SHARE_INFO_1_CONTAINER with every entry
// of shares and the status is NERR_Success (0); the entries' Buffer is a
// null pointer when shares is empty. For any other level the union arm is
// a null pointer, TotalEntries is 0 and the status is ERROR_INVALID_LEVEL.
// ResumeHandle is a null pointer if the request's was, and otherwise
// points to 0: the server always returns every share at once and ignores
// PreferedMaximumLength and the resume handle it was given.
func encodeShareEnum(q shareEnumRequest, shares []ShareInfo) []byte {
	w := &ndrWriter{}
	w.u32(q.level)
	w.u32(q.level) // the union discriminant (14.3.8)
	status, total := errorInvalidLevel, uint32(0)
	if q.level == 1 {
		status, total = 0, len32(len(shares))
		w.pointer(true)
		// The deferred SHARE_INFO_1_CONTAINER.
		w.u32(total)
		w.pointer(len(shares) > 0)
		if len(shares) > 0 {
			w.u32(total) // the conformant array's maximum count
			for _, s := range shares {
				w.pointer(true)
				w.u32(s.Type)
				w.pointer(true)
			}
			for _, s := range shares {
				w.wstring(s.Name)
				w.wstring(s.Remark)
			}
		}
	} else {
		w.pointer(false)
	}
	w.u32(total)
	if q.hasResume {
		w.pointer(true)
		w.u32(0)
	} else {
		w.pointer(false)
	}
	w.u32(status)
	return w.b
}
