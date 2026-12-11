package smbtest

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // NTLM is defined in terms of MD5 ([MS-NLMP] 3.3.2, 3.4.4.2)
	"crypto/rc4" //nolint:gosec // NTLM key exchange and sealing use RC4 ([MS-NLMP] 3.4.5)
	"crypto/subtle"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck,gosec // the NT hash is MD4 ([MS-NLMP] 3.3.2)
)

// This file is the server side of NTLMv2 ([MS-NLMP] 3.2.5.1.2, 3.3.2 and
// 3.4): checking an AUTHENTICATE_MESSAGE against Options.Users, recovering
// the exported session key and the NTLM message signatures that SPNEGO's
// mechListMIC uses.

// Further NTLM negotiate flags ([MS-NLMP] 2.2.2.5).
const ntlmAvFlagMICPresent = 0x00000002 // MsvAvFlags bit: the MIC field is set (2.2.2.1)

// More AV_PAIR identifiers ([MS-NLMP] 2.2.2.1).
const (
	avFlags      = 0x0006
	avTargetName = 0x0009
)

// ntlmOutcome is the result of checking an AUTHENTICATE_MESSAGE.
type ntlmOutcome struct {
	status     uint32 // 0, or the status that fails the SESSION_SETUP
	anonymous  bool
	guest      bool
	user       string // the configured user name, for share access
	sessionKey []byte // ExportedSessionKey; nil for anonymous and guest
	flags      uint32 // the AUTHENTICATE_MESSAGE NegotiateFlags
	micPresent bool   // MsvAvFlags says the MIC field is set
}

// ntlmExchange is what the acceptor keeps between the CHALLENGE_MESSAGE it
// sent and the AUTHENTICATE_MESSAGE it receives.
type ntlmExchange struct {
	negotiate []byte // the client's NEGOTIATE_MESSAGE
	challenge []byte // the CHALLENGE_MESSAGE sent
}

// ntowfv2 is NTOWFv2 of [MS-NLMP] 3.3.2: HMAC-MD5 keyed with the MD4 of the
// UTF-16LE password, over the UTF-16LE upper-case user name and the domain.
func ntowfv2(password, user, domain string) []byte {
	h := md4.New() //nolint:gosec // NTOWFv2 is defined with MD4
	h.Write(utf16le(password))
	m := hmac.New(md5.New, h.Sum(nil))
	m.Write(utf16le(strings.ToUpper(user) + domain))
	return m.Sum(nil)
}

// hmacMD5 returns HMAC-MD5(key, parts...).
func hmacMD5(key []byte, parts ...[]byte) []byte {
	m := hmac.New(md5.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// rc4K is RC4K(K, D) of [MS-NLMP] 6: D encrypted with a fresh RC4 key K.
func rc4K(key, data []byte) []byte {
	c, err := rc4.NewCipher(key) //nolint:gosec // RC4K of [MS-NLMP] 6
	if err != nil {
		panic("smbtest: bad RC4 key length") // NTLM keys are 16 bytes
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

// ntlmString decodes an NTLM string field: UTF-16LE with
// NTLMSSP_NEGOTIATE_UNICODE, else 8-bit characters (2.2.2.5 A and B).
func ntlmString(b []byte, flags uint32) string {
	if flags&ntlmUnicode == 0 {
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		return string(r)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// avPairs walks an AV_PAIR list (2.2.2.1) and returns the value of id, if
// present. ok is false if the list is malformed or has no MsvAvEOL.
func avPairs(list []byte, id uint16) (value []byte, found, ok bool) {
	for {
		if len(list) < 4 {
			return nil, false, false
		}
		typ, n := le.Uint16(list), int(le.Uint16(list[2:]))
		if len(list) < 4+n {
			return nil, false, false
		}
		if typ == avEOL {
			return value, found, true
		}
		if typ == id && !found {
			value, found = list[4:4+n], true
		}
		list = list[4+n:]
	}
}

// lookupUser finds name in users ignoring case ([MS-NLMP] 3.2.5.1.2: user
// names are case-insensitive) and returns the configured spelling.
func lookupUser(users map[string]string, name string) (canonical, password string, found bool) {
	for u, p := range users {
		if strings.EqualFold(u, name) {
			return u, p, true
		}
	}
	return "", "", false
}

// authenticate checks the AUTHENTICATE_MESSAGE msg as [MS-NLMP] 3.2.5.1.2
// describes, for NTLMv2 only. An NTLMv1 response (24 bytes or less) is
// refused, as the security policy 3.2.5.1.2 allows a server to enforce.
func (x *ntlmExchange) authenticate(msg []byte, o *Options) ntlmOutcome {
	anon, err := ntlmIsAnonymous(msg)
	if err != nil {
		return ntlmOutcome{status: SecInvalidToken}
	}
	if anon {
		if o.DenyAnonymous {
			return ntlmOutcome{status: StatusAccessDenied}
		}
		return ntlmOutcome{anonymous: true}
	}
	if len(msg) < 64 || len(x.challenge) < 32 {
		return ntlmOutcome{status: SecInvalidToken}
	}
	flags := le.Uint32(msg[60:])
	nt, _ := ntlmField(msg, 20) // ntlmIsAnonymous checked every field
	domainRaw, _ := ntlmField(msg, 28)
	userRaw, _ := ntlmField(msg, 36)
	encKey, _ := ntlmField(msg, 52)
	userName := ntlmString(userRaw, flags)
	domain := ntlmString(domainRaw, flags)
	serverChallenge := x.challenge[24:32]

	canonical, password, known := lookupUser(o.Users, userName)
	if !known {
		if o.MapToGuest {
			// 3.2.5.1.2: an unknown user may be logged in as Guest, with a
			// zero SessionBaseKey and so no session security (3.4).
			return ntlmOutcome{guest: true}
		}
		return ntlmOutcome{status: StatusLogonFailure}
	}
	// NTLMv2_RESPONSE (2.2.2.8): NTProofStr, then the 28-byte fixed part
	// of NTLMv2_CLIENT_CHALLENGE (2.2.2.7) and its AvPairs.
	if len(nt) < 16+28+4 {
		return ntlmOutcome{status: StatusLogonFailure}
	}
	proof, temp := nt[:16], nt[16:]
	var key []byte
	for _, dom := range []string{domain, ""} { // 3.2.5.1.2 retries with a NIL domain
		k := ntowfv2(password, userName, dom)
		if hmac.Equal(hmacMD5(k, serverChallenge, temp), proof) {
			key = k
			break
		}
	}
	if key == nil {
		return ntlmOutcome{status: StatusLogonFailure}
	}
	avFlagsValue, hasFlags, valid := avPairs(temp[28:], avFlags)
	if !valid || (hasFlags && len(avFlagsValue) != 4) {
		return ntlmOutcome{status: SecInvalidToken}
	}
	micPresent := hasFlags && le.Uint32(avFlagsValue)&ntlmAvFlagMICPresent != 0
	if o.TargetName != "" {
		name, found, _ := avPairs(temp[28:], avTargetName)
		if !found || ntlmString(name, ntlmUnicode) != o.TargetName {
			return ntlmOutcome{status: StatusLogonFailure}
		}
	}

	// 3.3.2 and 3.4.5.1: for NTLMv2 KeyExchangeKey is SessionBaseKey.
	kxKey := hmacMD5(key, proof)
	exported := kxKey
	if flags&ntlmKeyExch != 0 && flags&(ntlmSign|ntlmSeal) != 0 {
		// 3.2.5.1.2: KEY_EXCH needs a valid EncryptedRandomSessionKey.
		if len(encKey) != 16 {
			return ntlmOutcome{status: SecInvalidToken}
		}
		exported = rc4K(kxKey, encKey)
	}
	if micPresent {
		// 2.2.1.3: MIC follows the 8-byte Version at offset 72.
		if len(msg) < 88 {
			return ntlmOutcome{status: SecInvalidToken}
		}
		zeroed := bytes.Clone(msg)
		clear(zeroed[72:88])
		mic := hmacMD5(exported, x.negotiate, x.challenge, zeroed)
		if !hmac.Equal(mic, msg[72:88]) {
			return ntlmOutcome{status: StatusLogonFailure}
		}
	}
	return ntlmOutcome{user: canonical, sessionKey: exported, flags: flags, micPresent: micPresent}
}

// NTLM key derivation constants ([MS-NLMP] 3.4.5.2 and 3.4.5.3), each with
// its terminating NUL.
const (
	magicClientSign = "session key to client-to-server signing key magic constant\x00"
	magicServerSign = "session key to server-to-client signing key magic constant\x00"
	magicClientSeal = "session key to client-to-server sealing key magic constant\x00"
	magicServerSeal = "session key to server-to-client sealing key magic constant\x00"
)

// ntlmMAC computes the NTLMSSP_MESSAGE_SIGNATURE of msg with sequence number
// 0 and a fresh sealing handle ([MS-NLMP] 3.4.4; [MS-SPNG] 3.2.5.1 and
// 3.3.5.1 restore the RC4 state after the mechListMIC). fromClient selects
// the client-to-server or server-to-client keys.
func ntlmMAC(exported []byte, flags uint32, msg []byte, fromClient bool) ([]byte, bool) {
	sig := make([]byte, 16)
	le.PutUint32(sig, 1) // Version
	if flags&ntlmSign == 0 {
		// 3.4.4.3: without NEGOTIATE_SIGN the rest is zero.
		return sig, true
	}
	if flags&ntlmExtendedSession == 0 {
		return nil, false // 3.4.5.2: no signing key without extended session security
	}
	checksum := hmacMD5(ntlmSignKey(exported, fromClient), []byte{0, 0, 0, 0}, msg)[:8] // SeqNum 0
	if flags&ntlmKeyExch != 0 {
		checksum = rc4K(ntlmSealKey(exported, flags, fromClient), checksum)
	}
	copy(sig[4:12], checksum)
	return sig, true
}

// ntlmSignKey is SIGNKEY of [MS-NLMP] 3.4.5.2 with extended session
// security.
func ntlmSignKey(exported []byte, fromClient bool) []byte {
	magic := magicServerSign
	if fromClient {
		magic = magicClientSign
	}
	k := md5.Sum(append(bytes.Clone(exported), magic...)) //nolint:gosec // 3.4.5.2
	return k[:]
}

// ntlmSealKey is SEALKEY of [MS-NLMP] 3.4.5.3 with extended session
// security: the exported key cut to 128, 56 or 40 bits, then MD5 with the
// direction's constant.
func ntlmSealKey(exported []byte, flags uint32, fromClient bool) []byte {
	base := exported
	switch {
	case flags&ntlm128 != 0:
	case flags&ntlm56 != 0:
		base = exported[:7]
	default:
		base = exported[:5]
	}
	magic := magicServerSeal
	if fromClient {
		magic = magicClientSeal
	}
	k := md5.Sum(append(bytes.Clone(base), magic...)) //nolint:gosec // 3.4.5.3
	return k[:]
}

// verifyNTLMMAC reports whether sig is the client's signature of msg.
func verifyNTLMMAC(exported []byte, flags uint32, msg, sig []byte) bool {
	want, ok := ntlmMAC(exported, flags, msg, true)
	return ok && subtle.ConstantTimeCompare(want, sig) == 1
}
