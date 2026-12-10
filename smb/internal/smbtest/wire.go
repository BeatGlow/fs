package smbtest

import (
	"encoding/binary"
	"time"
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
	flagSigned        = 0x00000008 // 2.2.1.2 SMB2_FLAGS_SIGNED

	commandNegotiate = 0x0000 // 2.2.1.2 SMB2 NEGOTIATE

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

// NTSTATUS values the server sends ([MS-ERREF] 2.3).
const (
	StatusInvalidParameter              uint32 = 0xC000000D // STATUS_INVALID_PARAMETER
	StatusNotSupported                  uint32 = 0xC00000BB // STATUS_NOT_SUPPORTED
	StatusNoPreauthIntegrityHashOverlap uint32 = 0xC05D0000 // STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP
)

var le = binary.LittleEndian

// header is the part of a SYNC SMB2 header (2.2.1.2) the server reads.
type header struct {
	creditCharge uint16
	command      uint16
	flags        uint32
	messageID    uint64
	asyncID      uint64 // ASYNC form only (2.2.1.1)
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
	h.messageID = le.Uint64(msg[24:])
	if h.flags&flagServerToRedir != 0 {
		return header{}, false
	}
	if h.flags&flagAsyncCommand != 0 {
		h.asyncID = le.Uint64(msg[32:])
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
// intervals since 1601-01-01 UTC.
func fileTime(t time.Time) uint64 {
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100 ns
	return uint64(t.UnixNano()/100 + epochDiff)
}

// align8 rounds n up to a multiple of 8.
func align8(n int) int {
	return (n + 7) &^ 7
}
