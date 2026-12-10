package ntlm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// challengeHeaderSize is the CHALLENGE_MESSAGE fixed part up to and including
// TargetInfoFields. The 8-byte Version field follows it.
const challengeHeaderSize = 48

// Challenge is a decoded CHALLENGE_MESSAGE (MS-NLMP section 2.2.1.2). All
// byte slices are copies of the input.
type Challenge struct {
	// Flags is the server's NegotiateFlags (section 2.2.2.5).
	Flags uint32

	// ServerChallenge is the server's 64-bit nonce.
	ServerChallenge [8]byte

	// TargetName is the server's authentication realm: its domain, or its
	// own name outside a domain. It is decoded from UTF-16LE when Unicode
	// was negotiated and from OEM bytes otherwise (non-ASCII bytes become
	// U+FFFD).
	TargetName string

	// TargetInfo is the AV_PAIR list without the closing MsvAvEOL (section
	// 2.2.2.1), empty when the server sent none.
	TargetInfo []AVPair

	// Version is the server's VERSION structure (section 2.2.2.10), kept for
	// debugging only. All zero unless NegotiateVersion is set in Flags.
	Version [8]byte
}

// AVPair is one attribute/value pair of a TargetInfo list (MS-NLMP section
// 2.2.2.1).
type AVPair struct {
	// ID is the AvId, one of the Av* constants or an unknown value.
	ID uint16

	// Value is the raw AV_PAIR value.
	Value []byte
}

// Lookup returns the value of the first AV pair with the given ID.
func (c *Challenge) Lookup(id uint16) ([]byte, bool) {
	for _, p := range c.TargetInfo {
		if p.ID == id {
			return p.Value, true
		}
	}
	return nil, false
}

// LookupString returns the first AV pair with the given ID decoded as a
// UTF-16LE string, as MS-NLMP section 2.2.2.1 requires for the name pairs
// (AvNbComputerName, AvNbDomainName, AvDNSComputerName, ...).
func (c *Challenge) LookupString(id uint16) (string, bool) {
	v, ok := c.Lookup(id)
	if !ok {
		return "", false
	}
	return decodeUTF16(v), true
}

// ParseChallenge decodes a CHALLENGE_MESSAGE. It checks the signature and
// MessageType, that the server chose Unicode or OEM (section 2.2.2.5: with
// neither the message is invalid), that every payload field lies inside the
// message and after the fixed header, and that a TargetInfo list holds at
// most 64 pairs and ends with MsvAvEOL.
func ParseChallenge(b []byte) (*Challenge, error) {
	if len(b) > MaxMessageSize {
		return nil, fmt.Errorf("%w: CHALLENGE_MESSAGE of %d bytes exceeds %d", ErrMalformed, len(b), MaxMessageSize)
	}
	if len(b) < challengeHeaderSize {
		return nil, fmt.Errorf("%w: CHALLENGE_MESSAGE of %d bytes is shorter than %d", ErrMalformed, len(b), challengeHeaderSize)
	}
	if !bytes.Equal(b[:8], signature[:]) {
		return nil, fmt.Errorf("%w: bad signature", ErrMalformed)
	}
	if t := binary.LittleEndian.Uint32(b[8:12]); t != typeChallenge {
		return nil, fmt.Errorf("%w: MessageType %d, want %d", ErrMalformed, t, typeChallenge)
	}
	c := &Challenge{Flags: binary.LittleEndian.Uint32(b[20:24])}
	copy(c.ServerChallenge[:], b[24:32])
	// b[32:40] is Reserved and ignored.

	unicode := c.Flags&NegotiateUnicode != 0
	if !unicode && c.Flags&NegotiateOEM == 0 {
		return nil, fmt.Errorf("%w: server selected neither Unicode nor OEM", ErrMalformed)
	}

	headerEnd := challengeHeaderSize
	if c.Flags&NegotiateVersion != 0 {
		// The Version field is only meaningful with NTLMSSP_NEGOTIATE_VERSION
		// (section 2.2.1.2); then it must be present.
		headerEnd += len(c.Version)
		if len(b) < headerEnd {
			return nil, fmt.Errorf("%w: CHALLENGE_MESSAGE too short for Version", ErrMalformed)
		}
		copy(c.Version[:], b[challengeHeaderSize:headerEnd])
	}

	// Section 2.2.1.2 ties TargetName to NTLMSSP_REQUEST_TARGET and
	// TargetInfo to NTLMSSP_NEGOTIATE_TARGET_INFO, but servers do not always
	// echo the flags: the section 4.2.4.3 example carries a TargetName
	// without NTLMSSP_REQUEST_TARGET. A field is therefore decoded whenever
	// its length is non-zero, and must then be well formed.
	name, err := payloadField(b, 12, headerEnd, "TargetName")
	if err != nil {
		return nil, err
	}
	if unicode {
		if len(name)%2 != 0 {
			return nil, fmt.Errorf("%w: odd TargetNameLen %d with Unicode", ErrMalformed, len(name))
		}
		c.TargetName = decodeUTF16(name)
	} else {
		c.TargetName = decodeOEM(name)
	}
	info, err := payloadField(b, 40, headerEnd, "TargetInfo")
	if err != nil {
		return nil, err
	}
	if len(info) > 0 {
		if c.TargetInfo, err = parseAVPairs(info); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// payloadField returns the bytes a Len/MaxLen/BufferOffset triple at off
// points to. A non-empty field must start at or after headerEnd and end
// inside b. MaxLen is ignored, as section 2.2.1 requires.
func payloadField(b []byte, off, headerEnd int, name string) ([]byte, error) {
	n := int(binary.LittleEndian.Uint16(b[off:]))
	start := int64(binary.LittleEndian.Uint32(b[off+4:]))
	if n == 0 {
		return nil, nil
	}
	if start < int64(headerEnd) || start+int64(n) > int64(len(b)) {
		return nil, fmt.Errorf("%w: %s at offset %d length %d outside the %d-byte payload area", ErrMalformed, name, start, n, len(b))
	}
	return b[start : start+int64(n)], nil
}

// parseAVPairs decodes an AV_PAIR list (section 2.2.2.1). The list must end
// with MsvAvEOL of length 0 and nothing may follow it: section 2.2.1.2 says
// TargetInfo's length is the sum of its pairs.
func parseAVPairs(b []byte) ([]AVPair, error) {
	var pairs []AVPair
	for n := 0; ; n++ {
		if n == maxAVPairs {
			return nil, fmt.Errorf("%w: more than %d AV pairs", ErrMalformed, maxAVPairs)
		}
		if len(b) < 4 {
			return nil, fmt.Errorf("%w: AV pair list without MsvAvEOL", ErrMalformed)
		}
		id := binary.LittleEndian.Uint16(b)
		size := int(binary.LittleEndian.Uint16(b[2:]))
		b = b[4:]
		if size > len(b) {
			return nil, fmt.Errorf("%w: AV pair 0x%04x of %d bytes overruns TargetInfo", ErrMalformed, id, size)
		}
		if id == AvEOL {
			if size != 0 {
				return nil, fmt.Errorf("%w: MsvAvEOL with length %d", ErrMalformed, size)
			}
			if len(b) != 0 {
				return nil, fmt.Errorf("%w: %d bytes after MsvAvEOL", ErrMalformed, len(b))
			}
			return pairs, nil
		}
		if err := checkAVPair(id, size); err != nil {
			return nil, err
		}
		pairs = append(pairs, AVPair{ID: id, Value: bytes.Clone(b[:size])})
		b = b[size:]
	}
}

// checkAVPair checks the lengths section 2.2.2.1 fixes. Name pairs must be
// whole UTF-16 code units.
func checkAVPair(id uint16, size int) error {
	var ok bool
	switch id {
	case AvFlags:
		ok = size == 4
	case AvTimestamp:
		ok = size == 8
	case AvNbComputerName, AvNbDomainName, AvDNSComputerName, AvDNSDomainName, AvDNSTreeName, AvTargetName:
		ok = size%2 == 0
	default:
		ok = true
	}
	if !ok {
		return fmt.Errorf("%w: AV pair 0x%04x has bad length %d", ErrMalformed, id, size)
	}
	return nil
}

// decodeUTF16 decodes little-endian UTF-16 without a byte order mark. An odd
// trailing byte is dropped and unpaired surrogates become U+FFFD.
func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// decodeOEM decodes an OEM string. The OEM code page is agreed out of band
// (MS-NLMP section 2.2), so only ASCII is trusted; other bytes become U+FFFD.
func decodeOEM(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if c < 0x80 {
			sb.WriteByte(c)
		} else {
			sb.WriteRune('�')
		}
	}
	return sb.String()
}

// encodeUTF16 encodes s as little-endian UTF-16 without a byte order mark.
func encodeUTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}
