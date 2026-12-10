package wire

import (
	"fmt"
)

// FileID identifies an open (MS-SMB2 section 2.2.14.1).
type FileID struct {
	Persistent uint64
	Volatile   uint64
}

// RelatedFileID is the FileId a related compound request carries to mean
// "the file opened by the previous request" (MS-SMB2 section 3.2.4.1.4).
var RelatedFileID = FileID{^uint64(0), ^uint64(0)}

func appendFileID(b []byte, id FileID) []byte {
	b = le.AppendUint64(b, id.Persistent)
	return le.AppendUint64(b, id.Volatile)
}

func decodeFileID(b []byte) FileID {
	return FileID{Persistent: le.Uint64(b), Volatile: le.Uint64(b[8:])}
}

// Access mask bits (MS-SMB2 section 2.2.13.1). FILE_LIST_DIRECTORY has the
// same value as FILE_READ_DATA.
const (
	AccessReadData       uint32 = 0x00000001
	AccessListDirectory  uint32 = 0x00000001
	AccessWriteData      uint32 = 0x00000002
	AccessAppendData     uint32 = 0x00000004
	AccessReadEA         uint32 = 0x00000008
	AccessWriteEA        uint32 = 0x00000010
	AccessExecute        uint32 = 0x00000020
	AccessDeleteChild    uint32 = 0x00000040
	AccessReadAttributes uint32 = 0x00000080
	AccessWriteAttribute uint32 = 0x00000100
	AccessDelete         uint32 = 0x00010000
	AccessReadControl    uint32 = 0x00020000
	AccessWriteDAC       uint32 = 0x00040000
	AccessWriteOwner     uint32 = 0x00080000
	AccessSynchronize    uint32 = 0x00100000
	AccessSystemSecurity uint32 = 0x01000000
	AccessMaximumAllowed uint32 = 0x02000000
	AccessGenericAll     uint32 = 0x10000000
	AccessGenericExecute uint32 = 0x20000000
	AccessGenericWrite   uint32 = 0x40000000
	AccessGenericRead    uint32 = 0x80000000
)

// ShareAccess bits.
const (
	ShareRead   uint32 = 0x1
	ShareWrite  uint32 = 0x2
	ShareDelete uint32 = 0x4
)

// CreateDisposition values; the client only ever sends FileOpen.
const (
	FileSupersede   uint32 = 0
	FileOpen        uint32 = 1
	FileCreate      uint32 = 2
	FileOpenIf      uint32 = 3
	FileOverwrite   uint32 = 4
	FileOverwriteIf uint32 = 5
)

// CreateOptions bits the client uses.
const (
	OptDirectoryFile    uint32 = 0x00000001
	OptNonDirectoryFile uint32 = 0x00000040
	OptOpenReparsePoint uint32 = 0x00200000
)

// ImpersonationImpersonation is the impersonation level clients send.
const ImpersonationImpersonation uint32 = 2

// OplockLevelNone asks for no oplock.
const OplockLevelNone uint8 = 0

// MaxPathBytes bounds a path name in UTF-16 bytes (32 Ki code units).
const MaxPathBytes = 64 << 10

// CreateRequest is the body of an SMB2 CREATE request without create
// contexts (MS-SMB2 section 2.2.13).
type CreateRequest struct {
	DesiredAccess     uint32
	FileAttributes    uint32
	ShareAccess       uint32
	CreateDisposition uint32
	CreateOptions     uint32

	// Name is the path relative to the share root, with backslash
	// separators and no leading backslash. Empty opens the root.
	Name string
}

// AppendCreateRequest appends r to b, whose SMB2 header starts at b[base].
func AppendCreateRequest(b []byte, base int, r *CreateRequest) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	name := AppendUTF16(nil, r.Name)
	if len(name) > 0xFFFF || len(name) > MaxPathBytes {
		return b, fmt.Errorf("create: name of %d bytes: %w", len(name), ErrMalformed)
	}
	const fixed = 56
	b = le.AppendUint16(b, 57)
	b = append(b, 0, OplockLevelNone) // SecurityFlags, RequestedOplockLevel
	b = le.AppendUint32(b, ImpersonationImpersonation)
	b = le.AppendUint64(b, 0) // SmbCreateFlags
	b = le.AppendUint64(b, 0) // Reserved
	b = le.AppendUint32(b, r.DesiredAccess)
	b = le.AppendUint32(b, r.FileAttributes)
	b = le.AppendUint32(b, r.ShareAccess)
	b = le.AppendUint32(b, r.CreateDisposition)
	b = le.AppendUint32(b, r.CreateOptions)
	b = le.AppendUint16(b, HeaderSize+fixed)
	b = le.AppendUint16(b, uint16(len(name))) //nolint:gosec // checked above
	b = le.AppendUint32(b, 0)                 // CreateContextsOffset
	b = le.AppendUint32(b, 0)                 // CreateContextsLength
	if len(name) == 0 {
		// The request carries at least one byte of Buffer (StructureSize
		// 57 counts it).
		return append(b, 0), nil
	}
	return append(b, name...), nil
}

// FileTimes and sizes shared by the CREATE and CLOSE responses and
// FileNetworkOpenInformation.
type FileTimes struct {
	CreationTime   FileTime
	LastAccessTime FileTime
	LastWriteTime  FileTime
	ChangeTime     FileTime
	AllocationSize int64
	EndOfFile      int64
	Attributes     uint32
}

func decodeFileTimes(b []byte) FileTimes {
	return FileTimes{
		CreationTime:   FileTime(le.Uint64(b)),
		LastAccessTime: FileTime(le.Uint64(b[8:])),
		LastWriteTime:  FileTime(le.Uint64(b[16:])),
		ChangeTime:     FileTime(le.Uint64(b[24:])),
		AllocationSize: int64(le.Uint64(b[32:])), //nolint:gosec // signed on the wire
		EndOfFile:      int64(le.Uint64(b[40:])), //nolint:gosec // signed on the wire
		Attributes:     le.Uint32(b[48:]),
	}
}

// CreateResponse is a decoded CREATE response (MS-SMB2 section 2.2.14).
// Create contexts are not decoded; the client asks for none.
type CreateResponse struct {
	OplockLevel  uint8
	CreateAction uint32
	FileTimes
	FileID FileID
}

// DecodeCreateResponse decodes the CREATE response in msg.
func DecodeCreateResponse(msg []byte) (*CreateResponse, error) {
	body, err := fixedBody(msg, 89, 88, "create response")
	if err != nil {
		return nil, err
	}
	r := &CreateResponse{
		OplockLevel:  body[2],
		CreateAction: le.Uint32(body[4:]),
		FileTimes:    decodeFileTimes(body[8:]),
		FileID:       decodeFileID(body[64:]),
	}
	if r.EndOfFile < 0 || r.AllocationSize < 0 {
		return nil, fmt.Errorf("create response: negative size: %w", ErrMalformed)
	}
	return r, nil
}

// CloseFlagPostQueryAttrib asks CLOSE to return the file's attributes.
const CloseFlagPostQueryAttrib uint16 = 0x0001

// AppendCloseRequest appends a CLOSE request for id.
func AppendCloseRequest(b []byte, base int, id FileID, flags uint16) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	b = le.AppendUint16(b, 24)
	b = le.AppendUint16(b, flags)
	b = le.AppendUint32(b, 0)
	return appendFileID(b, id), nil
}

// CloseResponse is a decoded CLOSE response. The times and sizes are valid
// only when Flags has CloseFlagPostQueryAttrib.
type CloseResponse struct {
	Flags uint16
	FileTimes
}

// DecodeCloseResponse decodes the CLOSE response in msg.
func DecodeCloseResponse(msg []byte) (*CloseResponse, error) {
	body, err := fixedBody(msg, 60, 60, "close response")
	if err != nil {
		return nil, err
	}
	return &CloseResponse{Flags: le.Uint16(body[2:]), FileTimes: decodeFileTimes(body[8:])}, nil
}

// ReadRequest is the body of an SMB2 READ request (MS-SMB2 section
// 2.2.19).
type ReadRequest struct {
	FileID       FileID
	Offset       uint64
	Length       uint32
	MinimumCount uint32
}

// AppendReadRequest appends r to b.
func AppendReadRequest(b []byte, base int, r *ReadRequest) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	b = le.AppendUint16(b, 49)
	b = append(b, 0, 0) // Padding, Flags
	b = le.AppendUint32(b, r.Length)
	b = le.AppendUint64(b, r.Offset)
	b = appendFileID(b, r.FileID)
	b = le.AppendUint32(b, r.MinimumCount)
	b = le.AppendUint32(b, 0) // Channel
	b = le.AppendUint32(b, 0) // RemainingBytes
	b = le.AppendUint16(b, 0) // ReadChannelInfoOffset
	b = le.AppendUint16(b, 0) // ReadChannelInfoLength
	return append(b, 0), nil  // one byte of Buffer, counted by StructureSize 49
}

// DecodeReadResponse returns the data of the READ response in msg. It
// aliases msg.
func DecodeReadResponse(msg []byte) ([]byte, error) {
	body, err := fixedBody(msg, 17, 16, "read response")
	if err != nil {
		return nil, err
	}
	return buffer32(msg, uint32(body[2]), le.Uint32(body[4:]), HeaderSize+16, "read data")
}

// QUERY_DIRECTORY flags (MS-SMB2 section 2.2.33).
const (
	QueryRestartScans      uint8 = 0x01
	QueryReturnSingleEntry uint8 = 0x02
	QueryIndexSpecified    uint8 = 0x04
	QueryReopen            uint8 = 0x10
)

// QueryDirectoryRequest is the body of an SMB2 QUERY_DIRECTORY request.
type QueryDirectoryRequest struct {
	InfoClass          uint8
	Flags              uint8
	FileID             FileID
	Pattern            string
	OutputBufferLength uint32
}

// AppendQueryDirectoryRequest appends r to b.
func AppendQueryDirectoryRequest(b []byte, base int, r *QueryDirectoryRequest) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	pat := AppendUTF16(nil, r.Pattern)
	if len(pat) == 0 || len(pat) > 0xFFFF {
		return b, fmt.Errorf("query directory: pattern of %d bytes: %w", len(pat), ErrMalformed)
	}
	b = le.AppendUint16(b, 33)
	b = append(b, r.InfoClass, r.Flags)
	b = le.AppendUint32(b, 0) // FileIndex
	b = appendFileID(b, r.FileID)
	b = le.AppendUint16(b, HeaderSize+32)
	b = le.AppendUint16(b, uint16(len(pat))) //nolint:gosec // checked above
	b = le.AppendUint32(b, r.OutputBufferLength)
	return append(b, pat...), nil
}

// DecodeQueryDirectoryResponse returns the output buffer of the
// QUERY_DIRECTORY response in msg. It aliases msg.
func DecodeQueryDirectoryResponse(msg []byte) ([]byte, error) {
	return decodeOutputBuffer(msg, "query directory response")
}

// QUERY_INFO info types (MS-SMB2 section 2.2.37).
const (
	InfoFile       uint8 = 0x01
	InfoFilesystem uint8 = 0x02
)

// QueryInfoRequest is the body of an SMB2 QUERY_INFO request without an
// input buffer.
type QueryInfoRequest struct {
	InfoType           uint8
	InfoClass          uint8
	OutputBufferLength uint32
	FileID             FileID
}

// AppendQueryInfoRequest appends r to b.
func AppendQueryInfoRequest(b []byte, base int, r *QueryInfoRequest) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	b = le.AppendUint16(b, 41)
	b = append(b, r.InfoType, r.InfoClass)
	b = le.AppendUint32(b, r.OutputBufferLength)
	b = le.AppendUint16(b, 0) // InputBufferOffset
	b = le.AppendUint16(b, 0) // Reserved
	b = le.AppendUint32(b, 0) // InputBufferLength
	b = le.AppendUint32(b, 0) // AdditionalInformation
	b = le.AppendUint32(b, 0) // Flags
	b = appendFileID(b, r.FileID)
	return append(b, 0), nil // one byte of Buffer, counted by StructureSize 41
}

// DecodeQueryInfoResponse returns the output buffer of the QUERY_INFO
// response in msg. It aliases msg.
func DecodeQueryInfoResponse(msg []byte) ([]byte, error) {
	return decodeOutputBuffer(msg, "query info response")
}

func decodeOutputBuffer(msg []byte, what string) ([]byte, error) {
	body, err := fixedBody(msg, 9, 8, what)
	if err != nil {
		return nil, err
	}
	return buffer32(msg, uint32(le.Uint16(body[2:])), le.Uint32(body[4:]), HeaderSize+8, what)
}
