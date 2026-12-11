package smbtest

import (
	"encoding/binary"
	"time"
	"unicode/utf16"
)

// Constants from [MS-SMB2]. Section numbers refer to the 2026-07-14 edition.
const (
	headerSize = 64 // 2.2.1.2: StructureSize of the SYNC header

	// 2.1: Direct TCP transport header.
	transportHeaderSize = 4

	// maxFrame caps the StreamProtocolLength the server accepts. Larger
	// frames close the connection.
	maxFrame = 1 << 20

	flagServerToRedir = 0x00000001 // 2.2.1.2 SMB2_FLAGS_SERVER_TO_REDIR
	flagAsyncCommand  = 0x00000002 // 2.2.1.2 SMB2_FLAGS_ASYNC_COMMAND
	flagRelated       = 0x00000004 // 2.2.1.2 SMB2_FLAGS_RELATED_OPERATIONS
	flagSigned        = 0x00000008 // 2.2.1.2 SMB2_FLAGS_SIGNED

	negotiateRequestSize  = 36 // 2.2.3 StructureSize
	negotiateResponseSize = 65 // 2.2.4 StructureSize
	errorResponseSize     = 9  // 2.2.2 StructureSize

	signingEnabled  = 0x0001 // 2.2.4 SMB2_NEGOTIATE_SIGNING_ENABLED
	signingRequired = 0x0002 // 2.2.4 SMB2_NEGOTIATE_SIGNING_REQUIRED
)

// Dialect revision numbers (2.2.3).
const (
	Dialect202 uint16 = 0x0202 // SMB 2.0.2
	Dialect210 uint16 = 0x0210 // SMB 2.1
	Dialect300 uint16 = 0x0300 // SMB 3.0
	Dialect302 uint16 = 0x0302 // SMB 3.0.2
	Dialect311 uint16 = 0x0311 // SMB 3.1.1
)

// Global capability bits (2.2.4).
const (
	CapDFS               uint32 = 0x00000001 // SMB2_GLOBAL_CAP_DFS
	CapLeasing           uint32 = 0x00000002 // SMB2_GLOBAL_CAP_LEASING
	CapLargeMTU          uint32 = 0x00000004 // SMB2_GLOBAL_CAP_LARGE_MTU
	CapMultiChannel      uint32 = 0x00000008 // SMB2_GLOBAL_CAP_MULTI_CHANNEL
	CapPersistentHandles uint32 = 0x00000010 // SMB2_GLOBAL_CAP_PERSISTENT_HANDLES
	CapDirectoryLeasing  uint32 = 0x00000020 // SMB2_GLOBAL_CAP_DIRECTORY_LEASING
	CapEncryption        uint32 = 0x00000040 // SMB2_GLOBAL_CAP_ENCRYPTION
	CapNotifications     uint32 = 0x00000080 // SMB2_GLOBAL_CAP_NOTIFICATIONS
)

// Negotiate context types (2.2.3.1).
const (
	ContextPreauthIntegrity uint16 = 0x0001 // SMB2_PREAUTH_INTEGRITY_CAPABILITIES
	ContextEncryption       uint16 = 0x0002 // SMB2_ENCRYPTION_CAPABILITIES
	ContextCompression      uint16 = 0x0003 // SMB2_COMPRESSION_CAPABILITIES
	ContextNetname          uint16 = 0x0005 // SMB2_NETNAME_NEGOTIATE_CONTEXT_ID
	ContextTransport        uint16 = 0x0006 // SMB2_TRANSPORT_CAPABILITIES
	ContextRDMATransform    uint16 = 0x0007 // SMB2_RDMA_TRANSFORM_CAPABILITIES
	ContextSigning          uint16 = 0x0008 // SMB2_SIGNING_CAPABILITIES
)

// HashSHA512 is the only preauthentication integrity hash defined in
// 2.2.3.1.1.
const HashSHA512 uint16 = 0x0001

// PreauthSaltSize is the length of the salt the server puts in its
// SMB2_PREAUTH_INTEGRITY_CAPABILITIES response context.
const PreauthSaltSize = 32

// Cipher IDs (2.2.3.1.2).
const (
	CipherAES128CCM uint16 = 0x0001
	CipherAES128GCM uint16 = 0x0002
	CipherAES256CCM uint16 = 0x0003
	CipherAES256GCM uint16 = 0x0004
)

// Signing algorithm IDs (2.2.3.1.7).
const (
	SigningHMACSHA256 uint16 = 0x0000
	SigningAESCMAC    uint16 = 0x0001
	SigningAESGMAC    uint16 = 0x0002
)

// Command codes (2.2.1.2).
const (
	CommandNegotiate      uint16 = 0x0000
	CommandSessionSetup   uint16 = 0x0001
	CommandLogoff         uint16 = 0x0002
	CommandTreeConnect    uint16 = 0x0003
	CommandTreeDisconnect uint16 = 0x0004
	CommandCreate         uint16 = 0x0005
	CommandClose          uint16 = 0x0006
	CommandFlush          uint16 = 0x0007
	CommandRead           uint16 = 0x0008
	CommandWrite          uint16 = 0x0009
	CommandLock           uint16 = 0x000A
	CommandIoctl          uint16 = 0x000B
	CommandCancel         uint16 = 0x000C
	CommandEcho           uint16 = 0x000D
	CommandQueryDirectory uint16 = 0x000E
	CommandChangeNotify   uint16 = 0x000F
	CommandQueryInfo      uint16 = 0x0010
	CommandSetInfo        uint16 = 0x0011
	CommandOplockBreak    uint16 = 0x0012
)

// NTSTATUS values the server sends ([MS-ERREF] 2.3.1), and the two
// HRESULT values of [MS-ERREF] 2.1.1 that [MS-SMB2] 3.3.5.5.3 and 3.3.5.2.9
// use as status codes.
const (
	StatusPending                       uint32 = 0x00000103 // STATUS_PENDING
	StatusCancelled                     uint32 = 0xC0000120 // STATUS_CANCELLED
	StatusMoreProcessingRequired        uint32 = 0xC0000016 // STATUS_MORE_PROCESSING_REQUIRED
	StatusLogonFailure                  uint32 = 0xC000006D // STATUS_LOGON_FAILURE
	StatusAccessDenied                  uint32 = 0xC0000022 // STATUS_ACCESS_DENIED
	StatusUserSessionDeleted            uint32 = 0xC0000203 // STATUS_USER_SESSION_DELETED
	StatusBadNetworkName                uint32 = 0xC00000CC // STATUS_BAD_NETWORK_NAME
	StatusNetworkNameDeleted            uint32 = 0xC00000C9 // STATUS_NETWORK_NAME_DELETED
	StatusRequestNotAccepted            uint32 = 0xC00000D0 // STATUS_REQUEST_NOT_ACCEPTED
	StatusInvalidParameter              uint32 = 0xC000000D // STATUS_INVALID_PARAMETER
	StatusInvalidHandle                 uint32 = 0xC0000008 // STATUS_INVALID_HANDLE
	StatusNotSupported                  uint32 = 0xC00000BB // STATUS_NOT_SUPPORTED
	StatusInternalError                 uint32 = 0xC00000E5 // STATUS_INTERNAL_ERROR
	StatusObjectNameInvalid             uint32 = 0xC0000033 // STATUS_OBJECT_NAME_INVALID
	StatusObjectNameNotFound            uint32 = 0xC0000034 // STATUS_OBJECT_NAME_NOT_FOUND
	StatusObjectPathNotFound            uint32 = 0xC000003A // STATUS_OBJECT_PATH_NOT_FOUND
	StatusNotADirectory                 uint32 = 0xC0000103 // STATUS_NOT_A_DIRECTORY
	StatusFileIsADirectory              uint32 = 0xC00000BA // STATUS_FILE_IS_A_DIRECTORY
	StatusStoppedOnSymlink              uint32 = 0x8000002D // STATUS_STOPPED_ON_SYMLINK
	StatusFileClosed                    uint32 = 0xC0000128 // STATUS_FILE_CLOSED
	StatusEndOfFile                     uint32 = 0xC0000011 // STATUS_END_OF_FILE
	StatusInvalidDeviceRequest          uint32 = 0xC0000010 // STATUS_INVALID_DEVICE_REQUEST
	StatusNoMoreFiles                   uint32 = 0x80000006 // STATUS_NO_MORE_FILES
	StatusNoSuchFile                    uint32 = 0xC000000F // STATUS_NO_SUCH_FILE
	StatusBufferOverflow                uint32 = 0x80000005 // STATUS_BUFFER_OVERFLOW
	StatusBufferTooSmall                uint32 = 0xC0000023 // STATUS_BUFFER_TOO_SMALL
	StatusInfoLengthMismatch            uint32 = 0xC0000004 // STATUS_INFO_LENGTH_MISMATCH
	StatusInvalidInfoClass              uint32 = 0xC0000003 // STATUS_INVALID_INFO_CLASS
	StatusNotAReparsePoint              uint32 = 0xC0000275 // STATUS_NOT_A_REPARSE_POINT
	StatusNoPreauthIntegrityHashOverlap uint32 = 0xC05D0000 // STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP
	SecInvalidToken                     uint32 = 0x80090308 // SEC_E_INVALID_TOKEN
	SecUnsupportedFunction              uint32 = 0x80090302 // SEC_E_UNSUPPORTED_FUNCTION
)

var le = binary.LittleEndian

// header is the part of a SYNC SMB2 header (2.2.1.2) the server reads.
type header struct {
	creditCharge uint16
	command      uint16
	flags        uint32
	nextCommand  uint32
	messageID    uint64
	asyncID      uint64 // ASYNC form only (2.2.1.1)
	treeID       uint32 // SYNC form only
	sessionID    uint64
}

// parseHeader checks the fixed fields of a request header and returns the
// ones the server needs. ok is false if msg is not an SMB2 request.
func parseHeader(msg []byte) (h header, ok bool) {
	if len(msg) < headerSize {
		return header{}, false
	}
	if msg[0] != 0xFE || msg[1] != 'S' || msg[2] != 'M' || msg[3] != 'B' {
		return header{}, false
	}
	if le.Uint16(msg[4:]) != headerSize {
		return header{}, false
	}
	h.creditCharge = le.Uint16(msg[6:])
	h.command = le.Uint16(msg[12:])
	h.flags = le.Uint32(msg[16:])
	h.nextCommand = le.Uint32(msg[20:])
	h.messageID = le.Uint64(msg[24:])
	h.sessionID = le.Uint64(msg[40:])
	if h.flags&flagServerToRedir != 0 {
		return header{}, false
	}
	if h.flags&flagAsyncCommand != 0 {
		h.asyncID = le.Uint64(msg[32:])
	} else {
		h.treeID = le.Uint32(msg[36:])
	}
	return h, true
}

// responseHeader builds the header of a response to the request header req
// following 3.3.4.4: same fields as the request, with Status set,
// NextCommand 0, SERVER_TO_REDIR set and the signature cleared. A request
// with a non-zero AsyncId keeps it, keeps the ASYNC flag and gets no credits.
func responseHeader(req []byte, h header, status uint32, credits uint16) []byte {
	out := make([]byte, headerSize)
	copy(out, req[:headerSize])
	le.PutUint32(out[8:], status)
	flags := uint32(flagServerToRedir)
	if h.asyncID != 0 {
		flags |= flagAsyncCommand
		credits = 0
	}
	le.PutUint16(out[14:], credits)
	le.PutUint32(out[16:], flags)
	le.PutUint32(out[20:], 0) // NextCommand
	clear(out[48:64])         // Signature
	return out
}

// errorResponse builds an SMB2 ERROR Response (2.2.2) with no error data.
// ErrorContextCount and ByteCount are 0. The body is 9 bytes, matching
// StructureSize, with one zero byte standing in for the empty ErrorData.
func errorResponse(req []byte, h header, status uint32, credits uint16) []byte {
	out := responseHeader(req, h, status, credits)
	body := make([]byte, errorResponseSize)
	le.PutUint16(body[0:], errorResponseSize)
	return append(out, body...)
}

// fileTime converts t to a FILETIME ([MS-DTYP] 2.3.3): 100-nanosecond
// intervals since 1601-01-01 UTC. The zero time and times before 1601 map
// to 0, and times past the year 2262 saturate.
func fileTime(t time.Time) uint64 {
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100 ns
	if t.IsZero() || t.Before(minFileTime) {
		return 0
	}
	if t.After(maxFileTime) {
		t = maxFileTime
	}
	return uint64(t.UnixNano()/100 + epochDiff) //nolint:gosec // non-negative after the checks above
}

var (
	minFileTime = time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)
	maxFileTime = time.Unix(0, 1<<63-1) // the last instant UnixNano can represent
)

// utf16le encodes s as UTF-16LE without a terminator.
func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		le.PutUint16(b[2*i:], c)
	}
	return b
}

// fromUTF16le decodes UTF-16LE bytes. An odd trailing byte is dropped.
func fromUTF16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// len32 converts a length the server has already bounded (frames are at most
// 16 MiB) to uint32.
func len32(n int) uint32 {
	return uint32(n) //nolint:gosec // callers pass bounded lengths
}

// len16 converts a length the server has already bounded to uint16.
func len16(n int) uint16 {
	return uint16(n) //nolint:gosec // callers pass bounded lengths
}

// align8 rounds n up to a multiple of 8.
func align8(n int) int {
	return (n + 7) &^ 7
}
