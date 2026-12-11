package spnego

import (
	"bytes"
	encasn1 "encoding/asn1"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// maxTokenSize is the largest SPNEGO token the package decodes, in bytes.
// Longer server tokens are rejected before any parsing.
const maxTokenSize = 64 << 10

// maxMechTypes caps the number of OIDs decoded from a MechTypeList.
const maxMechTypes = 64

// Tags used by RFC 4178 section 4.2. The module uses explicit tagging, so each
// context tag is a constructed wrapper around the inner type.
var (
	tagApplication0 = asn1.Tag(0x60) // [APPLICATION 0], constructed (RFC 2743 section 3.1)
	tagCtx0         = asn1.Tag(0).ContextSpecific().Constructed()
	tagCtx1         = asn1.Tag(1).ContextSpecific().Constructed()
	tagCtx2         = asn1.Tag(2).ContextSpecific().Constructed()
	tagCtx3         = asn1.Tag(3).ContextSpecific().Constructed()
	tagCtx4         = asn1.Tag(4).ContextSpecific().Constructed()
)

// negState values from RFC 4178 section 4.2.2.
const (
	stateAcceptCompleted  = 0
	stateAcceptIncomplete = 1
	stateReject           = 2
	stateRequestMIC       = 3
)

// negTokenResp is a decoded NegTokenResp (RFC 4178 section 4.2.2). Byte
// slices are copies, never aliases of the input.
type negTokenResp struct {
	hasState      bool
	state         int
	supportedMech encasn1.ObjectIdentifier // nil when absent
	responseToken []byte                   // nil when absent
	mechListMIC   []byte                   // nil when absent
	hasMIC        bool
}

// marshalMechTypes returns the DER encoding of a MechTypeList (SEQUENCE OF
// OBJECT IDENTIFIER). RFC 4178 section 5 a) computes the mechListMIC over
// exactly these bytes.
func marshalMechTypes(oids []encasn1.ObjectIdentifier) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, oid := range oids {
			b.AddASN1ObjectIdentifier(oid)
		}
	})
	return b.Bytes()
}

// marshalInitToken returns the InitialContextToken (RFC 2743 section 3.1)
// carrying a NegTokenInit (RFC 4178 section 4.2.1). mechTypes is the DER
// MechTypeList from marshalMechTypes. reqFlags and mechListMIC are omitted:
// RFC 4178 says the initiator SHOULD omit reqFlags, and a single-mechanism
// list needs no MIC in the first message.
func marshalInitToken(mechTypes, mechToken []byte) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(tagApplication0, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidSPNEGO)
		b.AddASN1(tagCtx0, func(b *cryptobyte.Builder) { // negTokenInit
			b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(tagCtx0, func(b *cryptobyte.Builder) {
					b.AddBytes(mechTypes)
				})
				if len(mechToken) > 0 {
					b.AddASN1(tagCtx2, func(b *cryptobyte.Builder) {
						b.AddASN1OctetString(mechToken)
					})
				}
			})
		})
	})
	return b.Bytes()
}

// marshalNegTokenResp returns a client NegTokenResp wrapped in the [1]
// NegotiationToken choice. Subsequent tokens carry no GSS framing (RFC 4178
// section 4.2). A negative state omits negState.
func marshalNegTokenResp(state int, responseToken, mechListMIC []byte) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(tagCtx1, func(b *cryptobyte.Builder) {
		b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			if state >= 0 {
				b.AddASN1(tagCtx0, func(b *cryptobyte.Builder) {
					b.AddASN1Enum(int64(state))
				})
			}
			if responseToken != nil {
				b.AddASN1(tagCtx2, func(b *cryptobyte.Builder) {
					b.AddASN1OctetString(responseToken)
				})
			}
			if mechListMIC != nil {
				b.AddASN1(tagCtx3, func(b *cryptobyte.Builder) {
					b.AddASN1OctetString(mechListMIC)
				})
			}
		})
	})
	return b.Bytes()
}

// parseNegTokenResp decodes a server NegTokenResp. It accepts unknown
// context-tagged fields after mechListMIC (the ASN.1 type is extensible) and
// rejects everything else that is not DER as RFC 4178 section 4 specifies.
func parseNegTokenResp(token []byte) (*negTokenResp, error) {
	if len(token) > maxTokenSize {
		return nil, fmt.Errorf("%w: token of %d bytes exceeds %d", errMalformed, len(token), maxTokenSize)
	}
	in := cryptobyte.String(token)
	var choice, seq cryptobyte.String
	if !in.ReadASN1(&choice, tagCtx1) || !in.Empty() {
		return nil, fmt.Errorf("%w: not a negTokenResp", errMalformed)
	}
	if !choice.ReadASN1(&seq, asn1.SEQUENCE) || !choice.Empty() {
		return nil, fmt.Errorf("%w: negTokenResp is not a SEQUENCE", errMalformed)
	}

	var r negTokenResp
	var field cryptobyte.String
	var present bool

	if !seq.ReadOptionalASN1(&field, &present, tagCtx0) {
		return nil, fmt.Errorf("%w: bad negState", errMalformed)
	}
	if present {
		if !field.ReadASN1Enum(&r.state) || !field.Empty() {
			return nil, fmt.Errorf("%w: bad negState", errMalformed)
		}
		if r.state < stateAcceptCompleted || r.state > stateRequestMIC {
			return nil, fmt.Errorf("%w: unknown negState %d", errMalformed, r.state)
		}
		r.hasState = true
	}

	if !seq.ReadOptionalASN1(&field, &present, tagCtx1) {
		return nil, fmt.Errorf("%w: bad supportedMech", errMalformed)
	}
	if present {
		if !field.ReadASN1ObjectIdentifier(&r.supportedMech) || !field.Empty() {
			return nil, fmt.Errorf("%w: bad supportedMech", errMalformed)
		}
	}

	if !seq.ReadOptionalASN1(&field, &present, tagCtx2) {
		return nil, fmt.Errorf("%w: bad responseToken", errMalformed)
	}
	if present {
		var v []byte
		if !field.ReadASN1Bytes(&v, asn1.OCTET_STRING) || !field.Empty() {
			return nil, fmt.Errorf("%w: bad responseToken", errMalformed)
		}
		r.responseToken = bytes.Clone(v)
		if r.responseToken == nil {
			r.responseToken = []byte{}
		}
	}

	if !seq.ReadOptionalASN1(&field, &r.hasMIC, tagCtx3) {
		return nil, fmt.Errorf("%w: bad mechListMIC", errMalformed)
	}
	if r.hasMIC {
		var v []byte
		if !field.ReadASN1Bytes(&v, asn1.OCTET_STRING) || !field.Empty() {
			return nil, fmt.Errorf("%w: bad mechListMIC", errMalformed)
		}
		r.mechListMIC = bytes.Clone(v)
	}

	if err := skipExtensions(seq, 3); err != nil {
		return nil, err
	}
	return &r, nil
}

// skipExtensions checks that rest holds only context-tagged elements with
// tag numbers above last, in increasing order, as the "..." extension marker
// allows. Their contents are ignored.
func skipExtensions(rest cryptobyte.String, last uint8) error {
	for !rest.Empty() {
		var elem cryptobyte.String
		var tag asn1.Tag
		if !rest.ReadAnyASN1(&elem, &tag) {
			return fmt.Errorf("%w: bad trailing field", errMalformed)
		}
		const classMask = 0xc0
		const numMask = 0x1f
		n := uint8(tag) & numMask
		if uint8(tag)&classMask != 0x80 || n <= last {
			return fmt.Errorf("%w: unexpected field with tag 0x%02x", errMalformed, uint8(tag))
		}
		last = n
	}
	return nil
}

// parseMechTypes decodes the contents of a MechTypeList (the bytes inside the
// SEQUENCE).
func parseMechTypes(list cryptobyte.String) ([]encasn1.ObjectIdentifier, error) {
	var oids []encasn1.ObjectIdentifier
	for !list.Empty() {
		if len(oids) == maxMechTypes {
			return nil, fmt.Errorf("%w: more than %d mechTypes", errMalformed, maxMechTypes)
		}
		var oid encasn1.ObjectIdentifier
		if !list.ReadASN1ObjectIdentifier(&oid) {
			return nil, fmt.Errorf("%w: bad mechType", errMalformed)
		}
		oids = append(oids, oid)
	}
	return oids, nil
}

// hintMechs parses the NegTokenInit2 hint a server puts in its SMB2 NEGOTIATE
// response (MS-SPNG section 2.2.1 and 3.2.5.2) and returns the mechTypes it
// lists, in the server's order. An empty token returns nil and no error, as
// does a hint without mechTypes. The hint is unauthenticated and only useful
// for choosing what to offer; reqFlags, mechToken, negHints and mechListMIC
// are checked for framing and otherwise ignored.
func hintMechs(token []byte) ([]encasn1.ObjectIdentifier, error) {
	if len(token) == 0 {
		return nil, nil
	}
	if len(token) > maxTokenSize {
		return nil, fmt.Errorf("%w: token of %d bytes exceeds %d", errMalformed, len(token), maxTokenSize)
	}
	in := cryptobyte.String(token)
	var app, choice, seq cryptobyte.String
	if !in.ReadASN1(&app, tagApplication0) || !in.Empty() {
		return nil, fmt.Errorf("%w: not a GSS InitialContextToken", errMalformed)
	}
	var mech encasn1.ObjectIdentifier
	if !app.ReadASN1ObjectIdentifier(&mech) {
		return nil, fmt.Errorf("%w: bad thisMech", errMalformed)
	}
	if !mech.Equal(oidSPNEGO) {
		return nil, fmt.Errorf("%w: thisMech %v is not SPNEGO", errMalformed, mech)
	}
	if !app.ReadASN1(&choice, tagCtx0) || !app.Empty() {
		return nil, fmt.Errorf("%w: not a negTokenInit", errMalformed)
	}
	if !choice.ReadASN1(&seq, asn1.SEQUENCE) || !choice.Empty() {
		return nil, fmt.Errorf("%w: negTokenInit is not a SEQUENCE", errMalformed)
	}

	var field cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&field, &present, tagCtx0) {
		return nil, fmt.Errorf("%w: bad mechTypes", errMalformed)
	}
	var oids []encasn1.ObjectIdentifier
	if present {
		var list cryptobyte.String
		if !field.ReadASN1(&list, asn1.SEQUENCE) || !field.Empty() {
			return nil, fmt.Errorf("%w: bad mechTypes", errMalformed)
		}
		var err error
		if oids, err = parseMechTypes(list); err != nil {
			return nil, err
		}
	}
	// reqFlags [1], mechToken [2], negHints [3], mechListMIC [4].
	for _, tag := range []asn1.Tag{tagCtx1, tagCtx2, tagCtx3, tagCtx4} {
		if !seq.SkipOptionalASN1(tag) {
			return nil, fmt.Errorf("%w: bad negTokenInit2 field", errMalformed)
		}
	}
	if err := skipExtensions(seq, 4); err != nil {
		return nil, err
	}
	return oids, nil
}
