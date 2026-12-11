package dcerpc

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// PDU types (C706 Table 12-1).
const (
	ptypeRequest  uint8 = 0
	ptypeResponse uint8 = 2
	ptypeFault    uint8 = 3
	ptypeBind     uint8 = 11
	ptypeBindAck  uint8 = 12
	ptypeBindNak  uint8 = 13
)

// pfc_flags bits (C706 section 12.6.3.1).
const (
	pfcFirstFrag uint8 = 0x01
	pfcLastFrag  uint8 = 0x02
)

const (
	// headerSize is the size of the common header fields.
	headerSize = 16

	// rpcVers and rpcVersMinor are the protocol version sent: 5.0
	// (C706 section 12.6.3.2).
	rpcVers      = 5
	rpcVersMinor = 0

	// requestHeaderSize and responseHeaderSize include alloc_hint,
	// p_cont_id, opnum or cancel_count, and (for a fault) the status
	// and padding before the stub.
	requestHeaderSize  = 24
	responseHeaderSize = 24
	faultHeaderSize    = 32
)

// drepLE is the data representation label: little-endian integers, ASCII
// characters, IEEE floating point (C706 section 14.1).
var drepLE = [4]byte{0x10, 0, 0, 0}

var le = binary.LittleEndian

// ErrProtocol means the server sent a PDU that the specification does
// not allow or that does not answer the call.
var ErrProtocol = errors.New("dcerpc: protocol violation")

// header is the common header of a connection-oriented PDU.
type header struct {
	ptype      uint8
	flags      uint8
	fragLength uint16
	authLength uint16
	callID     uint32
}

// appendHeader appends the common header; frag_length is patched by
// finish.
func appendHeader(b []byte, ptype, flags uint8, callID uint32) []byte {
	b = append(b, rpcVers, rpcVersMinor, ptype, flags)
	b = append(b, drepLE[:]...)
	b = le.AppendUint16(b, 0) // frag_length, set by finish
	b = le.AppendUint16(b, 0) // auth_length
	return le.AppendUint32(b, callID)
}

// finish sets frag_length of the PDU that starts at b[0].
func finish(b []byte) ([]byte, error) {
	if len(b) > 0xFFFF {
		return nil, fmt.Errorf("dcerpc: PDU of %d bytes", len(b))
	}
	le.PutUint16(b[8:], uint16(len(b))) //nolint:gosec // checked above
	return b, nil
}

// parseHeader decodes and checks the common header of pdu, which must be
// exactly frag_length bytes long.
func parseHeader(pdu []byte) (header, error) {
	var h header
	if len(pdu) < headerSize {
		return h, fmt.Errorf("%w: %d-byte PDU", ErrProtocol, len(pdu))
	}
	if pdu[0] != rpcVers || (pdu[1] != 0 && pdu[1] != 1) {
		return h, fmt.Errorf("%w: RPC version %d.%d", ErrProtocol, pdu[0], pdu[1])
	}
	if pdu[4]&0xF0 != drepLE[0] {
		// Every server this client talks to answers little-endian, as
		// asked; a big-endian answer would need a second decoder.
		return h, fmt.Errorf("%w: data representation % x", ErrProtocol, pdu[4:8])
	}
	h = header{
		ptype:      pdu[2],
		flags:      pdu[3],
		fragLength: le.Uint16(pdu[8:]),
		authLength: le.Uint16(pdu[10:]),
		callID:     le.Uint32(pdu[12:]),
	}
	if int(h.fragLength) != len(pdu) {
		return h, fmt.Errorf("%w: frag_length %d for %d bytes", ErrProtocol, h.fragLength, len(pdu))
	}
	if h.authLength != 0 {
		return h, fmt.Errorf("%w: authentication verifier on an unauthenticated binding", ErrProtocol)
	}
	return h, nil
}

// SyntaxID names an interface or a transfer syntax: a UUID and a version
// whose major number is in the low 16 bits (C706 section 12.6.3.1).
type SyntaxID struct {
	UUID    UUID
	Version uint32
}

func appendSyntax(b []byte, s SyntaxID) []byte {
	b = append(b, s.UUID[:]...)
	return le.AppendUint32(b, s.Version)
}

// NDR is the NDR 2.0 transfer syntax (C706 Appendix I, MS-RPCE section
// 2.2.4.12).
var NDR = SyntaxID{UUID: MustParseUUID("8a885d04-1ceb-11c9-9fe8-08002b104860"), Version: 2}

// UUID is a DCE UUID in its wire form: the first three fields little-endian.
type UUID [16]byte

// ParseUUID parses the text form "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".
func ParseUUID(s string) (UUID, error) {
	var u UUID
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return u, fmt.Errorf("dcerpc: bad UUID %q", s)
	}
	var raw [16]byte
	j := 0
	for i := 0; i < len(s); {
		if s[i] == '-' {
			i++
			continue
		}
		hi, ok1 := unhex(s[i])
		lo, ok2 := unhex(s[i+1])
		if !ok1 || !ok2 {
			return u, fmt.Errorf("dcerpc: bad UUID %q", s)
		}
		raw[j] = hi<<4 | lo
		i += 2
		j++
	}
	// time_low, time_mid and time_hi_and_version are sent little-endian.
	u[0], u[1], u[2], u[3] = raw[3], raw[2], raw[1], raw[0]
	u[4], u[5] = raw[5], raw[4]
	u[6], u[7] = raw[7], raw[6]
	copy(u[8:], raw[8:])
	return u, nil
}

// MustParseUUID is [ParseUUID] for constants; it panics on a bad string.
func MustParseUUID(s string) UUID {
	u, err := ParseUUID(s)
	if err != nil {
		panic(err)
	}
	return u
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// FaultError is a fault PDU: the server could not run the call. Status is
// the run-time fault code (C706 Appendix E, MS-RPCE section 2.2.2.4).
type FaultError struct {
	Status uint32
}

func (e *FaultError) Error() string {
	return fmt.Sprintf("dcerpc: call failed with fault %#08x", e.Status)
}
