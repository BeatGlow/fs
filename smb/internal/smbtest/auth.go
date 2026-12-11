package smbtest

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"
)

// This file holds the GSS side of SESSION_SETUP: the SPNEGO tokens of
// RFC 4178 section 4 and [MS-SPNG] 2.2.1, and an NTLM acceptor ([MS-NLMP])
// that accepts anonymous logons; ntlm.go checks the others.

// DER object identifiers, content octets only.
var (
	oidSPNEGO = []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}                         // 1.3.6.1.5.5.2 (RFC 4178 4.2)
	oidNTLM   = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a} // 1.3.6.1.4.1.311.2.2.10 ([MS-SPNG] 4)
)

// DER identifier octets used by the tokens.
const (
	tagOID         = 0x06
	tagOctetString = 0x04
	tagEnumerated  = 0x0a
	tagSequence    = 0x30
	tagGeneralStr  = 0x1b
	tagApp0        = 0x60 // [APPLICATION 0] constructed: GSS InitialContextToken
	tagCtx0        = 0xa0
	tagCtx1        = 0xa1
	tagCtx2        = 0xa2
	tagCtx3        = 0xa3
)

// negState values (RFC 4178 4.2.2).
const (
	negAcceptCompleted  = 0
	negAcceptIncomplete = 1
	negRequestMIC       = 3
)

// NTLM negotiate flags ([MS-NLMP] 2.2.2.5). The letters are the spec's bit
// names.
const (
	ntlmUnicode         uint32 = 0x00000001 // A
	ntlmOEM             uint32 = 0x00000002 // B
	ntlmRequestTarget   uint32 = 0x00000004 // C
	ntlmSign            uint32 = 0x00000010 // D
	ntlmSeal            uint32 = 0x00000020 // E
	ntlmLMKey           uint32 = 0x00000080 // G
	ntlmNTLM            uint32 = 0x00000200 // H
	ntlmAnonymous       uint32 = 0x00000800 // J
	ntlmAlwaysSign      uint32 = 0x00008000 // M
	ntlmTargetServer    uint32 = 0x00020000 // O
	ntlmExtendedSession uint32 = 0x00080000 // P
	ntlmTargetInfo      uint32 = 0x00800000 // S
	ntlmVersion         uint32 = 0x02000000 // T
	ntlm128             uint32 = 0x20000000 // U
	ntlmKeyExch         uint32 = 0x40000000 // V
	ntlm56              uint32 = 0x80000000 // W
)

// AV_PAIR identifiers ([MS-NLMP] 2.2.2.1).
const (
	avEOL             = 0x0000
	avNbComputerName  = 0x0001
	avNbDomainName    = 0x0002
	avDNSComputerName = 0x0003
	avTimestamp       = 0x0007
)

// Names the NTLM acceptor reports in its CHALLENGE_MESSAGE.
const (
	ntlmComputerName = "SMBTEST"
	ntlmDomainName   = "WORKGROUP"
	ntlmDNSName      = "smbtest.local"
)

var ntlmSignature = []byte("NTLMSSP\x00")

// errBadToken reports a token that does not parse.
var errBadToken = errors.New("smbtest: malformed security token")

// derTLV reads one DER element from b and returns its identifier octet, its
// content and the bytes after it. Only single-octet identifiers and definite
// lengths of up to four octets are accepted, which covers every SPNEGO token.
func derTLV(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errBadToken
	}
	tag = b[0]
	if tag&0x1f == 0x1f {
		return 0, nil, nil, errBadToken
	}
	n, p := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 || len(b) < 2+k {
			return 0, nil, nil, errBadToken
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		p += k
	}
	if n < 0 || n > len(b)-p {
		return 0, nil, nil, errBadToken
	}
	return tag, b[p : p+n], b[p+n:], nil
}

// derExpect reads one element and checks its identifier octet.
func derExpect(b []byte, want byte) (content, rest []byte, err error) {
	tag, content, rest, err := derTLV(b)
	if err != nil {
		return nil, nil, err
	}
	if tag != want {
		return nil, nil, errBadToken
	}
	return content, rest, nil
}

// der encodes one element with a definite length.
func der(tag byte, parts ...[]byte) []byte {
	var content []byte
	for _, p := range parts {
		content = append(content, p...)
	}
	out := []byte{tag}
	switch n := len(content); {
	case n < 0x80:
		out = append(out, byte(n))
	case n <= 0xff:
		out = append(out, 0x81, byte(n))
	case n <= 0xffff:
		out = binary.BigEndian.AppendUint16(append(out, 0x82), len16(n))
	default:
		out = binary.BigEndian.AppendUint32(append(out, 0x84), len32(n))
	}
	return append(out, content...)
}

// negTokenInit is the part of a NegTokenInit (RFC 4178 4.2.1) the acceptor
// uses.
type negTokenInit struct {
	mechTypes [][]byte // OID contents
	mechList  []byte   // the DER MechTypeList as received, which mechListMIC covers (RFC 4178 5)
	mechToken []byte
}

// parseInitialToken parses a GSS InitialContextToken (RFC 2743 3.1) that
// carries an SPNEGO NegTokenInit.
func parseInitialToken(tok []byte) (negTokenInit, error) {
	var t negTokenInit
	inner, rest, err := derExpect(tok, tagApp0)
	if err != nil || len(rest) != 0 {
		return t, errBadToken
	}
	oid, inner, err := derExpect(inner, tagOID)
	if err != nil || !bytes.Equal(oid, oidSPNEGO) {
		return t, errBadToken
	}
	choice, rest, err := derExpect(inner, tagCtx0)
	if err != nil || len(rest) != 0 {
		return t, errBadToken
	}
	seq, rest, err := derExpect(choice, tagSequence)
	if err != nil || len(rest) != 0 {
		return t, errBadToken
	}
	for len(seq) > 0 {
		tag, field, next, err := derTLV(seq)
		if err != nil {
			return t, err
		}
		seq = next
		switch tag {
		case tagCtx0: // mechTypes
			list, rest, err := derExpect(field, tagSequence)
			if err != nil || len(rest) != 0 {
				return t, errBadToken
			}
			t.mechList = field
			for len(list) > 0 {
				var oid []byte
				oid, list, err = derExpect(list, tagOID)
				if err != nil {
					return t, err
				}
				t.mechTypes = append(t.mechTypes, oid)
			}
		case tagCtx2: // mechToken
			t.mechToken, _, err = derExpect(field, tagOctetString)
			if err != nil {
				return t, err
			}
		default:
			// reqFlags, mechListMIC and extensions are ignored: [MS-SPNG]
			// 3.1.5.5 says the acceptor MUST ignore reqFlags.
		}
	}
	if len(t.mechTypes) == 0 {
		return t, errBadToken
	}
	return t, nil
}

// parseNegTokenResp parses a NegTokenResp (RFC 4178 4.2.2) and returns its
// responseToken and mechListMIC (nil when absent).
func parseNegTokenResp(tok []byte) (resp, mic []byte, err error) {
	choice, rest, err := derExpect(tok, tagCtx1)
	if err != nil || len(rest) != 0 {
		return nil, nil, errBadToken
	}
	seq, rest, err := derExpect(choice, tagSequence)
	if err != nil || len(rest) != 0 {
		return nil, nil, errBadToken
	}
	for len(seq) > 0 {
		tag, field, next, err := derTLV(seq)
		if err != nil {
			return nil, nil, err
		}
		seq = next
		switch tag {
		case tagCtx2:
			resp, _, err = derExpect(field, tagOctetString)
		case tagCtx3:
			mic, _, err = derExpect(field, tagOctetString)
			if mic == nil && err == nil {
				mic = []byte{} // present but empty
			}
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return resp, mic, nil
}

// negTokenResp encodes a NegTokenResp. supportedMech, responseToken and
// mechListMIC are left out when nil.
func negTokenResp(state byte, supportedMech, responseToken, mechListMIC []byte) []byte {
	parts := [][]byte{der(tagCtx0, der(tagEnumerated, []byte{state}))}
	if supportedMech != nil {
		parts = append(parts, der(tagCtx1, der(tagOID, supportedMech)))
	}
	if responseToken != nil {
		parts = append(parts, der(tagCtx2, der(tagOctetString, responseToken)))
	}
	if mechListMIC != nil {
		parts = append(parts, der(tagCtx3, der(tagOctetString, mechListMIC)))
	}
	return der(tagCtx1, der(tagSequence, parts...))
}

// SPNEGOHint returns a server-initiated NegTokenInit2 ([MS-SPNG] 2.2.1 and
// 3.2.5.2) that offers only NTLM, with the hintName
// "not_defined_in_RFC4178@please_ignore". Pass it as Options.SecurityBuffer
// to test clients that read the NEGOTIATE response's security buffer. The
// server does not send it by default.
func SPNEGOHint() []byte {
	mechTypes := der(tagCtx0, der(tagSequence, der(tagOID, oidNTLM)))
	hints := der(tagCtx3, der(tagSequence, der(tagCtx0, der(tagGeneralStr, []byte("not_defined_in_RFC4178@please_ignore")))))
	return der(tagApp0, der(tagOID, oidSPNEGO), der(tagCtx0, der(tagSequence, mechTypes, hints)))
}

// ntlmField reads an NTLM (Len, MaxLen, BufferOffset) field at msg[off:]
// and returns the bytes it points to.
func ntlmField(msg []byte, off int) ([]byte, error) {
	if len(msg) < off+8 {
		return nil, errBadToken
	}
	n := int(le.Uint16(msg[off:]))
	p := int(le.Uint32(msg[off+4:]))
	if n == 0 {
		return nil, nil
	}
	if p > len(msg) || n > len(msg)-p {
		return nil, errBadToken
	}
	return msg[p : p+n], nil
}

// ntlmMessageType checks the NTLMSSP signature and returns MessageType.
func ntlmMessageType(msg []byte) (uint32, error) {
	if len(msg) < 12 || !bytes.Equal(msg[:8], ntlmSignature) {
		return 0, errBadToken
	}
	return le.Uint32(msg[8:]), nil
}

// ntlmChallenge builds a CHALLENGE_MESSAGE ([MS-NLMP] 2.2.1.2) for the
// NEGOTIATE_MESSAGE negotiate, following the flag rules of 3.2.5.1.1.
func ntlmChallenge(negotiate []byte, now time.Time) ([]byte, error) {
	typ, err := ntlmMessageType(negotiate)
	if err != nil || typ != 1 || len(negotiate) < 16 {
		return nil, errBadToken
	}
	client := le.Uint32(negotiate[12:])

	flags := ntlmRequestTarget | ntlmNTLM | ntlmAlwaysSign | ntlmTargetInfo | ntlmTargetServer
	switch {
	case client&ntlmUnicode != 0:
		flags |= ntlmUnicode
	case client&ntlmOEM != 0:
		flags |= ntlmOEM
	}
	switch {
	case client&ntlmExtendedSession != 0:
		flags |= ntlmExtendedSession
	case client&ntlmLMKey != 0:
		flags |= ntlmLMKey
	}
	flags |= client & (ntlmSign | ntlmSeal | ntlmKeyExch | ntlmVersion)
	if client&(ntlmSign|ntlmSeal) != 0 {
		flags |= client & (ntlm128 | ntlm56)
	}

	var target []byte
	if flags&ntlmUnicode != 0 {
		target = utf16le(ntlmComputerName)
	} else {
		target = []byte(ntlmComputerName)
	}
	var info []byte
	avPair := func(id uint16, v []byte) {
		info = le.AppendUint16(info, id)
		info = le.AppendUint16(info, len16(len(v)))
		info = append(info, v...)
	}
	avPair(avNbComputerName, utf16le(ntlmComputerName))
	avPair(avNbDomainName, utf16le(ntlmDomainName))
	avPair(avDNSComputerName, utf16le(ntlmDNSName))
	avPair(avTimestamp, le.AppendUint64(nil, fileTime(now)))
	avPair(avEOL, nil)

	const fixed = 56
	m := make([]byte, fixed, fixed+len(target)+len(info))
	copy(m, ntlmSignature)
	le.PutUint32(m[8:], 2)
	le.PutUint16(m[12:], len16(len(target)))
	le.PutUint16(m[14:], len16(len(target)))
	le.PutUint32(m[16:], fixed)
	le.PutUint32(m[20:], flags)
	rand.Read(m[24:32]) // ServerChallenge; never returns an error (crypto/rand docs)
	le.PutUint16(m[40:], len16(len(info)))
	le.PutUint16(m[42:], len16(len(info)))
	le.PutUint32(m[44:], len32(fixed+len(target)))
	if flags&ntlmVersion != 0 {
		// VERSION (2.2.2.10): 10.0 build 0, NTLMSSP_REVISION_W2K3.
		copy(m[48:], []byte{10, 0, 0, 0, 0, 0, 0, 0x0f})
	}
	m = append(m, target...)
	return append(m, info...), nil
}

// ntlmIsAnonymous reports whether the AUTHENTICATE_MESSAGE msg asks for an
// anonymous logon, using the NullSession test of [MS-NLMP] 3.2.5.1.2: no
// user name, no NtChallengeResponse, and an LmChallengeResponse that is
// empty or Z(1). The NTLMSSP_NEGOTIATE_ANONYMOUS flag is not consulted
// (footnote <29> of 2.2.2.5 says Windows servers do not use it either).
func ntlmIsAnonymous(msg []byte) (bool, error) {
	typ, err := ntlmMessageType(msg)
	if err != nil || typ != 3 || len(msg) < 64 {
		return false, errBadToken
	}
	lm, err := ntlmField(msg, 12)
	if err != nil {
		return false, err
	}
	nt, err := ntlmField(msg, 20)
	if err != nil {
		return false, err
	}
	for _, off := range []int{28, 44, 52} { // domain, workstation, session key
		if _, err := ntlmField(msg, off); err != nil {
			return false, err
		}
	}
	user, err := ntlmField(msg, 36)
	if err != nil {
		return false, err
	}
	lmEmpty := len(lm) == 0 || (len(lm) == 1 && lm[0] == 0)
	return len(user) == 0 && len(nt) == 0 && lmEmpty, nil
}
