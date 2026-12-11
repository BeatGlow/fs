package ntlm

import (
	"encoding/binary"
	"errors"
	"math"
)

const (
	// negotiateSize is the NEGOTIATE_MESSAGE without payload: Signature,
	// MessageType, NegotiateFlags, DomainNameFields, WorkstationFields and
	// Version (section 2.2.1.1).
	negotiateSize = 40

	// authenticateSize is the AUTHENTICATE_MESSAGE without payload, through
	// the 16-byte MIC field (section 2.2.1.3).
	authenticateSize = 88

	// micOffset is where the 16-byte MIC field of an AUTHENTICATE_MESSAGE
	// starts, after the Version field (section 2.2.1.3).
	micOffset = 72
)

// marshalNegotiate builds a NEGOTIATE_MESSAGE (section 2.2.1.1) with no
// DomainName or WorkstationName: those are OEM strings only sent with the
// *_SUPPLIED flags, and section 3.1.5.1.1 leaves them empty. Their offsets
// point where the payload would start, as the section recommends. version is
// written as is; it must be zero unless NegotiateVersion is in flags.
func marshalNegotiate(flags uint32, version [8]byte) []byte {
	b := make([]byte, 0, negotiateSize)
	b = append(b, signature[:]...)
	b = binary.LittleEndian.AppendUint32(b, typeNegotiate)
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = appendFields(b, 0, negotiateSize) // DomainNameFields
	b = appendFields(b, 0, negotiateSize) // WorkstationFields
	b = append(b, version[:]...)
	return b
}

// authenticate holds the fields of an AUTHENTICATE_MESSAGE (section 2.2.1.3).
// Strings are already encoded in the negotiated character set.
type authenticate struct {
	flags                     uint32
	version                   [8]byte
	lmResponse                []byte
	ntResponse                []byte
	domain                    []byte
	user                      []byte
	workstation               []byte
	encryptedRandomSessionKey []byte
}

// errFieldTooLong reports a payload field that does not fit a 16-bit length.
var errFieldTooLong = errors.New("ntlm: AUTHENTICATE_MESSAGE field longer than 65535 bytes")

// marshal encodes the message with a zero MIC field, which the caller fills
// in at offset 72 once the MIC is known (section 3.1.5.1.2 computes it over
// the message with MIC set to zero).
//
// The payload order differs from the header order on purpose: the
// string fields come first, so with Unicode they start at even offsets as
// section 2.2.1.3 requires, followed by the binary responses and the key.
// Section 2.2.1.3 allows any payload order. An empty field's offset points
// where it would have started.
func (a *authenticate) marshal() ([]byte, error) {
	payload := [][]byte{a.domain, a.user, a.workstation, a.lmResponse, a.ntResponse, a.encryptedRandomSessionKey}
	offsets := make([]uint32, len(payload))
	total := authenticateSize
	for i, p := range payload {
		if len(p) > math.MaxUint16 {
			return nil, errFieldTooLong
		}
		offsets[i] = uint32(total)
		total += len(p)
	}
	const (
		domain = iota
		user
		workstation
		lm
		nt
		key
	)

	b := make([]byte, 0, total)
	b = append(b, signature[:]...)
	b = binary.LittleEndian.AppendUint32(b, typeAuthenticate)
	b = appendFields(b, len(a.lmResponse), offsets[lm])
	b = appendFields(b, len(a.ntResponse), offsets[nt])
	b = appendFields(b, len(a.domain), offsets[domain])
	b = appendFields(b, len(a.user), offsets[user])
	b = appendFields(b, len(a.workstation), offsets[workstation])
	b = appendFields(b, len(a.encryptedRandomSessionKey), offsets[key])
	b = binary.LittleEndian.AppendUint32(b, a.flags)
	b = append(b, a.version[:]...)
	b = append(b, make([]byte, 16)...) // MIC at micOffset
	for _, p := range payload {
		b = append(b, p...)
	}
	return b, nil
}

// appendFields appends a Len/MaxLen/BufferOffset triple with MaxLen equal
// to Len, as section 2.2.1 recommends. n must fit 16 bits.
func appendFields(b []byte, n int, offset uint32) []byte {
	b = binary.LittleEndian.AppendUint16(b, uint16(n)) //nolint:gosec // callers check n <= MaxUint16
	b = binary.LittleEndian.AppendUint16(b, uint16(n)) //nolint:gosec // as above
	return binary.LittleEndian.AppendUint32(b, offset)
}
