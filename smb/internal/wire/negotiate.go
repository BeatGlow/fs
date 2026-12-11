package wire

import (
	"fmt"
	"unicode/utf16"
)

// Dialect is an SMB2 dialect revision number (MS-SMB2 section 2.2.3).
type Dialect uint16

// Dialect revisions. DialectWildcard is only ever a response to an SMB1
// multi-protocol negotiate, which this client never sends.
const (
	Dialect202      Dialect = 0x0202
	Dialect210      Dialect = 0x0210
	Dialect300      Dialect = 0x0300
	Dialect302      Dialect = 0x0302
	Dialect311      Dialect = 0x0311
	DialectWildcard Dialect = 0x02FF
)

// String returns the dialect in dotted form, "3.1.1".
func (d Dialect) String() string {
	switch d {
	case Dialect202:
		return "2.0.2"
	case Dialect210:
		return "2.1"
	case Dialect300:
		return "3.0"
	case Dialect302:
		return "3.0.2"
	case Dialect311:
		return "3.1.1"
	case DialectWildcard:
		return "2.???"
	}
	return fmt.Sprintf("Dialect(0x%04x)", uint16(d))
}

// Is3 reports whether d belongs to the SMB 3.x dialect family.
func (d Dialect) Is3() bool { return d >= Dialect300 && d <= Dialect311 }

// SecurityMode bits (MS-SMB2 sections 2.2.3 and 2.2.4).
const (
	SigningEnabled  uint16 = 0x0001
	SigningRequired uint16 = 0x0002
)

// Global capability bits (MS-SMB2 sections 2.2.3 and 2.2.4).
const (
	CapLargeMTU   uint32 = 0x00000004
	CapEncryption uint32 = 0x00000040
)

// Negotiate context types (MS-SMB2 section 2.2.3.1).
const (
	CtxPreauthIntegrity uint16 = 0x0001
	CtxEncryption       uint16 = 0x0002
	CtxCompression      uint16 = 0x0003
	CtxNetname          uint16 = 0x0005
	CtxTransport        uint16 = 0x0006
	CtxRDMATransform    uint16 = 0x0007
	CtxSigning          uint16 = 0x0008
)

// HashSHA512 is the only pre-authentication integrity hash algorithm
// (MS-SMB2 section 2.2.3.1.1).
const HashSHA512 uint16 = 0x0001

// Cipher identifiers (MS-SMB2 section 2.2.3.1.2). CipherNone is what a
// server selects when it shares no cipher with the client.
const (
	CipherNone      uint16 = 0x0000
	CipherAES128CCM uint16 = 0x0001
	CipherAES128GCM uint16 = 0x0002
	CipherAES256CCM uint16 = 0x0003
	CipherAES256GCM uint16 = 0x0004
)

// Signing algorithm identifiers (MS-SMB2 section 2.2.3.1.7).
const (
	SigningHMACSHA256 uint16 = 0x0000
	SigningAESCMAC    uint16 = 0x0001
	SigningAESGMAC    uint16 = 0x0002
)

// CipherName returns the specification's name of cipher id, such as
// "AES-128-GCM", "none" for [CipherNone], or "cipher(0x0009)" for an unknown
// id.
func CipherName(id uint16) string {
	switch id {
	case CipherNone:
		return "none"
	case CipherAES128CCM:
		return "AES-128-CCM"
	case CipherAES128GCM:
		return "AES-128-GCM"
	case CipherAES256CCM:
		return "AES-256-CCM"
	case CipherAES256GCM:
		return "AES-256-GCM"
	}
	return fmt.Sprintf("cipher(%#04x)", id)
}

// SigningName returns the specification's name of signing algorithm id,
// such as "AES-GMAC", or "signing(0x0009)" for an unknown id.
func SigningName(id uint16) string {
	switch id {
	case SigningHMACSHA256:
		return "HMAC-SHA256"
	case SigningAESCMAC:
		return "AES-CMAC"
	case SigningAESGMAC:
		return "AES-GMAC"
	}
	return fmt.Sprintf("signing(%#04x)", id)
}

// CompressionNone is the compression algorithm "NONE" (MS-SMB2 section
// 2.2.3.1.3).
const CompressionNone uint16 = 0x0000

// Decoder limits for negotiation.
const (
	// maxNegotiateContexts bounds NegotiateContextCount in a response.
	maxNegotiateContexts = 32

	// maxContextIDs bounds the algorithm, cipher or transform count inside
	// one negotiate context.
	maxContextIDs = 64
)

// NegotiateContext is one entry of a NegotiateContextList. Data is the raw
// context data; the Parse* functions decode the types this client uses.
type NegotiateContext struct {
	Type uint16
	Data []byte
}

// NegotiateRequest is the body of an SMB2 NEGOTIATE request.
type NegotiateRequest struct {
	SecurityMode uint16
	Capabilities uint32
	ClientGUID   [16]byte
	Dialects     []Dialect

	// Contexts are sent only when Dialects contains 3.1.1.
	Contexts []NegotiateContext
}

// negotiateRequestSize is the StructureSize of a NEGOTIATE request.
const negotiateRequestSize = 36

// AppendNegotiateRequest appends the body of r to b. The SMB2 header that
// offsets are measured from starts at b[base]; the body must follow it
// directly, so len(b) must be base + [HeaderSize].
func AppendNegotiateRequest(b []byte, base int, r *NegotiateRequest) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	if len(r.Dialects) == 0 || len(r.Dialects) > 0xFFFF {
		return b, fmt.Errorf("negotiate: %d dialects: %w", len(r.Dialects), ErrMalformed)
	}
	has311 := false
	for _, d := range r.Dialects {
		has311 = has311 || d == Dialect311
	}
	if len(r.Contexts) > 0 && !has311 {
		return b, fmt.Errorf("negotiate: contexts without dialect 3.1.1: %w", ErrMalformed)
	}
	if len(r.Contexts) > 0xFFFF {
		return b, fmt.Errorf("negotiate: %d contexts: %w", len(r.Contexts), errTooMany)
	}
	b = le.AppendUint16(b, negotiateRequestSize)
	b = le.AppendUint16(b, uint16(len(r.Dialects))) //nolint:gosec // checked above
	b = le.AppendUint16(b, r.SecurityMode)
	b = le.AppendUint16(b, 0) // Reserved
	b = le.AppendUint32(b, r.Capabilities)
	b = append(b, r.ClientGUID[:]...)
	ctxField := len(b)
	b = le.AppendUint64(b, 0) // NegotiateContextOffset/Count/Reserved2, or ClientStartTime
	for _, d := range r.Dialects {
		b = le.AppendUint16(b, uint16(d))
	}
	if len(r.Contexts) == 0 {
		return b, nil
	}
	b = pad8(b, base)
	le.PutUint32(b[ctxField:], uint32(len(b)-base))       //nolint:gosec // a request is far below 4 GiB
	le.PutUint16(b[ctxField+4:], uint16(len(r.Contexts))) //nolint:gosec // checked above
	for i, c := range r.Contexts {
		if len(c.Data) > 0xFFFF {
			return b, fmt.Errorf("negotiate: context %#04x data %d bytes: %w", c.Type, len(c.Data), ErrMalformed)
		}
		if i > 0 {
			b = pad8(b, base)
		}
		b = le.AppendUint16(b, c.Type)
		b = le.AppendUint16(b, uint16(len(c.Data))) //nolint:gosec // checked above
		b = le.AppendUint32(b, 0)                   // Reserved
		b = append(b, c.Data...)
	}
	return b, nil
}

// PreauthContext returns a PREAUTH_INTEGRITY_CAPABILITIES context offering
// SHA-512 with salt.
func PreauthContext(salt []byte) NegotiateContext {
	d := le.AppendUint16(nil, 1)
	d = le.AppendUint16(d, uint16(len(salt))) //nolint:gosec // salts are 32 bytes
	d = le.AppendUint16(d, HashSHA512)
	return NegotiateContext{Type: CtxPreauthIntegrity, Data: append(d, salt...)}
}

// EncryptionContext returns an ENCRYPTION_CAPABILITIES context offering
// ciphers, most preferred first.
func EncryptionContext(ciphers ...uint16) NegotiateContext {
	return NegotiateContext{Type: CtxEncryption, Data: appendIDList(nil, ciphers)}
}

// SigningContext returns a SIGNING_CAPABILITIES context offering algs, most
// preferred first.
func SigningContext(algs ...uint16) NegotiateContext {
	return NegotiateContext{Type: CtxSigning, Data: appendIDList(nil, algs)}
}

// NetnameContext returns a NETNAME_NEGOTIATE_CONTEXT_ID context carrying the
// server name in UTF-16LE without a terminator.
func NetnameContext(name string) NegotiateContext {
	return NegotiateContext{Type: CtxNetname, Data: AppendUTF16(nil, name)}
}

// AppendUTF16 appends s as UTF-16LE without a terminator.
func AppendUTF16(b []byte, s string) []byte {
	for _, u := range utf16.Encode([]rune(s)) {
		b = le.AppendUint16(b, u)
	}
	return b
}

func appendIDList(b []byte, ids []uint16) []byte {
	b = le.AppendUint16(b, uint16(len(ids))) //nolint:gosec // a handful of ids
	for _, id := range ids {
		b = le.AppendUint16(b, id)
	}
	return b
}

// NegotiateResponse is a decoded SMB2 NEGOTIATE response. SecurityBuffer
// and the context data alias the message passed to [DecodeNegotiateResponse].
type NegotiateResponse struct {
	SecurityMode    uint16
	Dialect         Dialect
	ServerGUID      [16]byte
	Capabilities    uint32
	MaxTransactSize uint32
	MaxReadSize     uint32
	MaxWriteSize    uint32
	SystemTime      uint64
	ServerStartTime uint64
	SecurityBuffer  []byte

	// Contexts are decoded only when [Dialect] is 3.1.1.
	Contexts []NegotiateContext
}

const (
	negotiateResponseSize  = 65
	negotiateResponseFixed = 64 // StructureSize counts one byte of Buffer
)

// DecodeNegotiateResponse decodes the NEGOTIATE response in msg, which
// starts with the SMB2 header. It checks the structure: sizes, offsets and
// the context list layout. Whether the values make sense for the request is
// the caller's job.
func DecodeNegotiateResponse(msg []byte) (*NegotiateResponse, error) {
	body, err := field(msg, HeaderSize, negotiateResponseFixed)
	if err != nil {
		return nil, fmt.Errorf("negotiate response: %w", err)
	}
	if size := le.Uint16(body); size != negotiateResponseSize {
		return nil, fmt.Errorf("negotiate response: StructureSize %d: %w", size, ErrMalformed)
	}
	r := &NegotiateResponse{
		SecurityMode:    le.Uint16(body[2:]),
		Dialect:         Dialect(le.Uint16(body[4:])),
		Capabilities:    le.Uint32(body[24:]),
		MaxTransactSize: le.Uint32(body[28:]),
		MaxReadSize:     le.Uint32(body[32:]),
		MaxWriteSize:    le.Uint32(body[36:]),
		SystemTime:      le.Uint64(body[40:]),
		ServerStartTime: le.Uint64(body[48:]),
	}
	copy(r.ServerGUID[:], body[8:24])
	ctxCount := int(le.Uint16(body[6:]))
	secOff, secLen := int(le.Uint16(body[56:])), int(le.Uint16(body[58:]))
	ctxOff := u32Int(body[60:])

	if secLen > 0 {
		if secOff < HeaderSize+negotiateResponseFixed {
			return nil, fmt.Errorf("negotiate response: security buffer offset %d inside fixed fields: %w", secOff, ErrMalformed)
		}
		if r.SecurityBuffer, err = field(msg, secOff, secLen); err != nil {
			return nil, fmt.Errorf("negotiate response: security buffer: %w", err)
		}
	}
	if r.Dialect != Dialect311 || ctxCount == 0 {
		return r, nil
	}
	if ctxCount > maxNegotiateContexts {
		return nil, fmt.Errorf("negotiate response: %d contexts: %w", ctxCount, errTooMany)
	}
	if ctxOff < HeaderSize+negotiateResponseFixed || ctxOff%8 != 0 {
		return nil, fmt.Errorf("negotiate response: context offset %d: %w", ctxOff, ErrMalformed)
	}
	if secLen > 0 && ctxOff < secOff+secLen {
		return nil, fmt.Errorf("negotiate response: contexts overlap the security buffer: %w", ErrMalformed)
	}
	r.Contexts = make([]NegotiateContext, 0, ctxCount)
	pos := ctxOff
	for i := range ctxCount {
		if i > 0 {
			pos = align8(pos)
		}
		hdr, err := field(msg, pos, 8)
		if err != nil {
			return nil, fmt.Errorf("negotiate response: context %d: %w", i, err)
		}
		n := int(le.Uint16(hdr[2:]))
		data, err := field(msg, pos+8, n)
		if err != nil {
			return nil, fmt.Errorf("negotiate response: context %d data: %w", i, err)
		}
		r.Contexts = append(r.Contexts, NegotiateContext{Type: le.Uint16(hdr), Data: data})
		pos += 8 + n
	}
	return r, nil
}

// ParsePreauth decodes PREAUTH_INTEGRITY_CAPABILITIES data.
func ParsePreauth(data []byte) (algs []uint16, salt []byte, err error) {
	count, err := u16(data, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("preauth context: %w", err)
	}
	saltLen, err := u16(data, 2)
	if err != nil {
		return nil, nil, fmt.Errorf("preauth context: %w", err)
	}
	if count == 0 {
		return nil, nil, fmt.Errorf("preauth context: no hash algorithms: %w", ErrMalformed)
	}
	if count > maxContextIDs {
		return nil, nil, fmt.Errorf("preauth context: %d hash algorithms: %w", count, errTooMany)
	}
	algs, err = idList(data, 4, int(count))
	if err != nil {
		return nil, nil, fmt.Errorf("preauth context: %w", err)
	}
	if salt, err = field(data, 4+2*int(count), int(saltLen)); err != nil {
		return nil, nil, fmt.Errorf("preauth context salt: %w", err)
	}
	return algs, salt, nil
}

// ParseIDList decodes the data of an ENCRYPTION_CAPABILITIES or
// SIGNING_CAPABILITIES context: a count followed by that many 16-bit ids.
func ParseIDList(data []byte) ([]uint16, error) {
	count, err := u16(data, 0)
	if err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, fmt.Errorf("empty id list: %w", ErrMalformed)
	}
	if count > maxContextIDs {
		return nil, fmt.Errorf("%d ids: %w", count, errTooMany)
	}
	return idList(data, 2, int(count))
}

// ParseCompression decodes COMPRESSION_CAPABILITIES data.
func ParseCompression(data []byte) (algs []uint16, flags uint32, err error) {
	count, err := u16(data, 0)
	if err != nil {
		return nil, 0, err
	}
	if flags, err = u32(data, 4); err != nil {
		return nil, 0, err
	}
	if count == 0 {
		return nil, 0, fmt.Errorf("no compression algorithms: %w", ErrMalformed)
	}
	if count > maxContextIDs {
		return nil, 0, fmt.Errorf("%d compression algorithms: %w", count, errTooMany)
	}
	algs, err = idList(data, 8, int(count))
	return algs, flags, err
}

// ParseRDMATransforms decodes RDMA_TRANSFORM_CAPABILITIES data.
func ParseRDMATransforms(data []byte) ([]uint16, error) {
	count, err := u16(data, 0)
	if err != nil {
		return nil, err
	}
	if _, err := field(data, 0, 8); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, fmt.Errorf("no RDMA transforms: %w", ErrMalformed)
	}
	if count > maxContextIDs {
		return nil, fmt.Errorf("%d RDMA transforms: %w", count, errTooMany)
	}
	return idList(data, 8, int(count))
}

func idList(data []byte, off, count int) ([]uint16, error) {
	f, err := field(data, off, 2*count)
	if err != nil {
		return nil, err
	}
	ids := make([]uint16, count)
	for i := range ids {
		ids[i] = le.Uint16(f[2*i:])
	}
	return ids, nil
}
