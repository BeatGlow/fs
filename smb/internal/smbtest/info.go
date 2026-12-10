package smbtest

// QUERY_INFO ([MS-SMB2] 3.3.5.20) with the file information classes of
// [MS-FSCC] 2.4 and the file system classes of [MS-FSCC] 2.5.

// InfoType values (2.2.37).
const (
	infoFile       = 0x01
	infoFileSystem = 0x02
	infoSecurity   = 0x03
	infoQuota      = 0x04
)

// File information classes ([MS-FSCC] 2.4).
const (
	fileBasicInformation        = 4
	fileStandardInformation     = 5
	fileInternalInformation     = 6
	fileEaInformation           = 7
	fileAccessInformation       = 8
	filePositionInformation     = 14
	fileModeInformation         = 16
	fileAlignmentInformation    = 17
	fileAllInformation          = 18
	fileNetworkOpenInformation  = 34
	fileAttributeTagInformation = 35
)

// File system information classes ([MS-FSCC] 2.5).
const (
	fileFsVolumeInformation    = 1
	fileFsSizeInformation      = 3
	fileFsAttributeInformation = 5
	fileFsFullSizeInformation  = 7
)

// fsAttributes are the FileSystemAttributes of FileFsAttributeInformation
// ([MS-FSCC] 2.5.1): case-sensitive search, case-preserved names, Unicode
// names, reparse points and a read-only volume.
const fsAttributes uint32 = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000080 | 0x00080000

// Volume geometry reported by the size classes: 4096-byte clusters of eight
// 512-byte sectors, 4 GiB in all and none of it free.
const (
	volumeClusters    = 1 << 20
	sectorsPerCluster = 8
	bytesPerSector    = 512
)

// fsccFileClasses are all levels of the [MS-FSCC] 2.4 table. Those the
// server does not build answer STATUS_NOT_SUPPORTED (3.3.5.20.1), other
// values STATUS_INVALID_INFO_CLASS.
var fsccFileClasses = map[byte]bool{
	1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true, 9: true, 10: true,
	11: true, 12: true, 13: true, 14: true, 15: true, 16: true, 17: true, 18: true, 19: true, 20: true,
	21: true, 22: true, 23: true, 24: true, 25: true, 26: true, 27: true, 28: true, 29: true, 31: true,
	32: true, 33: true, 34: true, 35: true, 36: true, 37: true, 38: true, 39: true, 40: true, 44: true,
	45: true, 46: true, 48: true, 50: true, 54: true, 59: true, 60: true, 64: true, 65: true, 78: true,
	79: true, 80: true, 81: true,
}

// queryInfo processes QUERY_INFO (3.3.5.20).
func (c *conn) queryInfo(ctx *reqCtx, sess *session) result {
	body := ctx.body
	if !checkBody(body, 41) {
		return fail(StatusInvalidParameter)
	}
	infoType, class := body[2], body[3]
	outLen := le.Uint32(body[4:])
	inLen := le.Uint32(body[12:])
	fid, status := ctx.fileID(24)
	if status != 0 {
		return fail(status)
	}
	o, status := lookupOpen(sess, fid)
	if status != 0 {
		return fail(status)
	}
	if outLen > c.s.opts.MaxTransactSize || !c.checkCharge(ctx.h, uint64(max(inLen, outLen))) {
		return fail(StatusInvalidParameter)
	}

	var data []byte
	var fixed int
	switch infoType {
	case infoFile:
		data, fixed, status = c.fileInfo(o, class)
	case infoFileSystem:
		data, fixed, status = c.fsInfo(o, class)
	case infoSecurity, infoQuota:
		status = StatusNotSupported
	default:
		status = StatusInvalidParameter
	}
	if status != 0 {
		return fail(status)
	}
	// 3.3.5.20.1 and 3.3.5.20.2: too small for the fixed part is
	// STATUS_INFO_LENGTH_MISMATCH, with an empty error context for 3.1.1;
	// too small for the variable part returns what fits with
	// STATUS_BUFFER_OVERFLOW.
	if int(outLen) < fixed {
		return result{status: StatusInfoLengthMismatch, errCtx: true}
	}
	if len(data) > int(outLen) {
		data, status = data[:outLen], StatusBufferOverflow
	}
	b := make([]byte, 8, 8+len(data))
	le.PutUint16(b[0:], 9)
	le.PutUint16(b[2:], headerSize+8)
	le.PutUint32(b[4:], len32(len(data)))
	return result{status: status, body: append(b, data...)}
}

// fileInfo builds a file information class for o. fixed is the length of
// the class's fixed part.
func (c *conn) fileInfo(o *open, class byte) (data []byte, fixed int, status uint32) {
	switch class {
	case fileBasicInformation, fileAllInformation, fileNetworkOpenInformation, fileAttributeTagInformation:
		if o.granted&fileReadAttributes == 0 {
			return nil, 0, StatusAccessDenied // 3.3.5.20.1
		}
	case fileStandardInformation, fileInternalInformation, fileEaInformation, fileAccessInformation,
		filePositionInformation, fileModeInformation, fileAlignmentInformation:
	default:
		if fsccFileClasses[class] {
			return nil, 0, StatusNotSupported
		}
		return nil, 0, StatusInvalidInfoClass
	}
	if o.pipe != nil {
		return nil, 0, StatusNotSupported // a pipe has no file metadata here
	}
	m, err := c.meta(o.tree, o.path)
	if err != nil {
		return nil, 0, statusFor(err, StatusFileClosed)
	}
	t := c.times(m)
	basic := func() []byte { // FILE_BASIC_INFORMATION (2.4.7)
		b := make([]byte, 40)
		for i, v := range t {
			le.PutUint64(b[8*i:], v)
		}
		le.PutUint32(b[32:], m.attrs)
		return b
	}
	standard := func() []byte { // FILE_STANDARD_INFORMATION (2.4.47)
		b := make([]byte, 24)
		le.PutUint64(b[0:], m.allocation())
		le.PutUint64(b[8:], uint64(m.size)) //nolint:gosec // sizes are non-negative
		le.PutUint32(b[16:], 1)             // NumberOfLinks
		if m.attrs&attrDirectory != 0 {
			b[21] = 1 // Directory
		}
		return b
	}
	switch class {
	case fileBasicInformation:
		return basic(), 40, 0
	case fileStandardInformation:
		return standard(), 24, 0
	case fileInternalInformation: // 2.4.27
		return le.AppendUint64(nil, m.id), 8, 0
	case fileEaInformation: // 2.4.13: EaSize
		return make([]byte, 4), 4, 0
	case fileAccessInformation: // 2.4.1: AccessFlags
		return le.AppendUint32(nil, o.granted), 4, 0
	case filePositionInformation: // 2.4.40: CurrentByteOffset 0 (3.3.5.20.1)
		return make([]byte, 8), 8, 0
	case fileModeInformation, fileAlignmentInformation: // 2.4.31, 2.4.3
		return make([]byte, 4), 4, 0
	case fileNetworkOpenInformation: // 2.4.34
		b := make([]byte, 56)
		for i, v := range t {
			le.PutUint64(b[8*i:], v)
		}
		le.PutUint64(b[32:], m.allocation())
		le.PutUint64(b[40:], uint64(m.size)) //nolint:gosec // sizes are non-negative
		le.PutUint32(b[48:], m.attrs)
		return b, 56, 0
	case fileAttributeTagInformation: // 2.4.6
		b := le.AppendUint32(nil, m.attrs)
		var tag uint32
		if m.attrs&attrReparsePoint != 0 {
			tag = reparseTagSymlink
		}
		return le.AppendUint32(b, tag), 8, 0
	default: // fileAllInformation, 2.4.2
		b := append(basic(), standard()...)
		b = le.AppendUint64(b, m.id)      // InternalInformation
		b = le.AppendUint32(b, 0)         // EaInformation
		b = le.AppendUint32(b, o.granted) // AccessInformation
		b = le.AppendUint64(b, 0)         // PositionInformation
		b = le.AppendUint32(b, 0)         // ModeInformation
		b = le.AppendUint32(b, 0)         // AlignmentInformation
		// 3.3.5.20.1: an empty FileNameInformation.
		b = le.AppendUint32(b, 0)
		return b, 100, 0
	}
}

// fsInfo builds a file system information class for o's share.
func (c *conn) fsInfo(o *open, class byte) (data []byte, fixed int, status uint32) {
	switch class {
	case fileFsVolumeInformation: // 2.5.9
		label := []rune(o.tree.share)
		if len(label) > 32 {
			label = label[:32]
		}
		l := utf16le(string(label))
		b := make([]byte, 18, 18+len(l))
		le.PutUint32(b[8:], c.s.opts.VolumeSerial)
		le.PutUint32(b[12:], len32(len(l)))
		return append(b, l...), 18, 0
	case fileFsSizeInformation: // 2.5.8
		b := make([]byte, 24)
		le.PutUint64(b[0:], volumeClusters)
		le.PutUint32(b[16:], sectorsPerCluster)
		le.PutUint32(b[20:], bytesPerSector)
		return b, 24, 0
	case fileFsAttributeInformation: // 2.5.1
		name := utf16le("NTFS")
		b := make([]byte, 12, 12+len(name))
		le.PutUint32(b[0:], fsAttributes)
		le.PutUint32(b[4:], 255)
		le.PutUint32(b[8:], len32(len(name)))
		return append(b, name...), 12, 0
	case fileFsFullSizeInformation: // 2.5.4
		b := make([]byte, 32)
		le.PutUint64(b[0:], volumeClusters)
		le.PutUint32(b[24:], sectorsPerCluster)
		le.PutUint32(b[28:], bytesPerSector)
		return b, 32, 0
	case 2, 4, 6, 8, 9, 10, 11: // other [MS-FSCC] 2.5 classes
		return nil, 0, StatusNotSupported
	}
	return nil, 0, StatusInvalidInfoClass
}
