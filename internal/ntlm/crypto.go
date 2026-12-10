package ntlm

import (
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // MS-NLMP requires MD5; it stays inside this package
	"crypto/rc4" //nolint:gosec // MS-NLMP requires RC4; it stays inside this package
	"encoding/binary"
	"strings"
	"time"

	"golang.org/x/crypto/md4" //nolint:gosec,staticcheck // the NT hash is MD4 (MS-NLMP section 3.3.2)
)

// Magic constants of SIGNKEY and SEALKEY (MS-NLMP sections 3.4.5.2 and
// 3.4.5.3). They are null-terminated ASCII strings; the NUL is hashed too.
const (
	clientSignMagic = "session key to client-to-server signing key magic constant\x00"
	serverSignMagic = "session key to server-to-client signing key magic constant\x00"
	clientSealMagic = "session key to client-to-server sealing key magic constant\x00"
	serverSealMagic = "session key to server-to-client sealing key magic constant\x00"
)

// avFlagMIC is the MsvAvFlags bit saying the AUTHENTICATE_MESSAGE carries a
// MIC (MS-NLMP section 2.2.2.1, value 0x00000002).
const avFlagMIC = 0x00000002

// ntlmv2Version is both Responserversion and HiResponserversion of the
// NTLMv2 temp structure (MS-NLMP section 3.3.2).
const ntlmv2Version = 1

// filetimeEpoch is the number of 100-nanosecond intervals from 1601-01-01,
// the FILETIME epoch, to the Unix epoch.
const filetimeEpoch = 116444736000000000

// hmacMD5 returns HMAC_MD5(key, ConcatenationOf(parts...)) (MS-NLMP
// section 6).
func hmacMD5(key []byte, parts ...[]byte) []byte {
	m := hmac.New(md5.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// ntowfv2 returns NTOWFv2(Passwd, User, UserDom) of MS-NLMP section 3.3.2:
// HMAC_MD5(MD4(UNICODE(Passwd)), UNICODE(Uppercase(User) || UserDom)).
// LMOWFv2 is the same function, so the result is ResponseKeyNT and
// ResponseKeyLM at once.
func ntowfv2(password, user, domain string) []byte {
	pw := encodeUTF16(password)
	h := md4.New() //nolint:gosec // as above
	h.Write(pw)
	clear(pw)
	nt := h.Sum(nil)
	key := hmacMD5(nt, encodeUTF16(strings.ToUpper(user)+domain))
	clear(nt)
	return key
}

// ntlmv2Temp builds temp of MS-NLMP section 3.3.2: Responserversion,
// HiResponserversion, Z(6), Time, ClientChallenge, Z(4), ServerName, Z(4).
// avPairs is ServerName, the encoded AV_PAIR list ending in MsvAvEOL.
func ntlmv2Temp(timestamp, clientChallenge [8]byte, avPairs []byte) []byte {
	b := make([]byte, 0, 28+len(avPairs)+4)
	b = append(b, ntlmv2Version, ntlmv2Version)
	b = append(b, make([]byte, 6)...)
	b = append(b, timestamp[:]...)
	b = append(b, clientChallenge[:]...)
	b = append(b, make([]byte, 4)...)
	b = append(b, avPairs...)
	return append(b, make([]byte, 4)...)
}

// filetime encodes t as a little-endian FILETIME, the MsvAvTimestamp and
// Time format (MS-NLMP sections 2.2.2.1 and 3.3.2). Times before 1601 become
// zero.
func filetime(t time.Time) [8]byte {
	var out [8]byte
	// Seconds and nanoseconds are split so that dates past 2262, which
	// overflow UnixNano, still encode.
	ft := t.Unix()*10_000_000 + int64(t.Nanosecond()/100) + filetimeEpoch
	if ft > 0 {
		binary.LittleEndian.PutUint64(out[:], uint64(ft))
	}
	return out
}

// rc4K returns RC4K(key, data) of MS-NLMP section 6: data encrypted with a
// fresh RC4 stream keyed with key.
func rc4K(key, data []byte) []byte {
	c, err := rc4.NewCipher(key) //nolint:gosec // RC4 is required by MS-NLMP
	if err != nil {
		// key is always 5 to 16 bytes here; rc4 accepts 1 to 256.
		panic("ntlm: " + err.Error())
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

// signKey returns SIGNKEY(NegFlg, ExportedSessionKey, Mode) of MS-NLMP
// section 3.4.5.2, or nil without extended session security.
func signKey(flags uint32, exportedSessionKey []byte, client bool) []byte {
	if flags&negotiateExtendedSessionSecurity == 0 {
		return nil
	}
	magic := serverSignMagic
	if client {
		magic = clientSignMagic
	}
	h := md5.New() //nolint:gosec // as above
	h.Write(exportedSessionKey)
	h.Write([]byte(magic))
	return h.Sum(nil)
}

// sealKey returns SEALKEY(NegFlg, ExportedSessionKey, Mode) of MS-NLMP
// section 3.4.5.3 for extended session security, the only mode a password
// Client accepts: the key is cut to 128, 56 or 40 bits as negotiated, then
// hashed with the direction's magic constant.
func sealKey(flags uint32, exportedSessionKey []byte, client bool) []byte {
	key := exportedSessionKey
	switch {
	case flags&negotiate128 != 0:
	case flags&negotiate56 != 0:
		key = key[:7]
	default:
		key = key[:5]
	}
	magic := serverSealMagic
	if client {
		magic = clientSealMagic
	}
	h := md5.New() //nolint:gosec // as above
	h.Write(key)
	h.Write([]byte(magic))
	return h.Sum(nil)
}

// mac returns the NTLMSSP_MESSAGE_SIGNATURE of MS-NLMP section 3.4.4.2
// (extended session security): Version 1, the first eight bytes of
// HMAC_MD5(signingKey, ConcatenationOf(seqNum, message)), and seqNum. When a
// key exchange was negotiated, handle is the direction's RC4 sealing state
// and encrypts the checksum; otherwise handle is nil.
func mac(handle *rc4.Cipher, signingKey []byte, seqNum uint32, message []byte) [16]byte {
	var sig [16]byte
	binary.LittleEndian.PutUint32(sig[0:4], 1)
	seq := binary.LittleEndian.AppendUint32(nil, seqNum)
	sum := hmacMD5(signingKey, seq, message)
	copy(sig[4:12], sum[:8])
	if handle != nil {
		handle.XORKeyStream(sig[4:12], sig[4:12])
	}
	binary.LittleEndian.PutUint32(sig[12:16], seqNum)
	return sig
}

// clientAVPairs encodes the AV_PAIR list the client sends inside temp
// (MS-NLMP section 3.1.5.1.2), which the NTProofStr covers. It is the
// server's list with these changes:
//
//   - MsvAvFlags gains the MIC bit, or is added with it.
//   - MsvAvChannelBindings is Z(16), because SMB has no channel bindings. A
//     channel binding the server sent is dropped.
//   - MsvAvTargetName is targetName, the UTF-16LE SPN of the server the
//     user asked for, or empty when there is none. A target name the server
//     sent is dropped: echoing it would let a server that relays the login
//     name the server it relays to, and that server would find its own name
//     in the response.
//
// The list ends with MsvAvEOL.
func clientAVPairs(info []avPair, targetName []byte) []byte {
	var b []byte
	hasFlags := false
	for _, p := range info {
		switch p.ID {
		case avFlags:
			v := binary.LittleEndian.Uint32(p.Value) | avFlagMIC
			b = appendAVPair(b, avFlags, binary.LittleEndian.AppendUint32(nil, v))
			hasFlags = true
		case avChannelBindings, avTargetName:
		default:
			b = appendAVPair(b, p.ID, p.Value)
		}
	}
	if !hasFlags {
		b = appendAVPair(b, avFlags, binary.LittleEndian.AppendUint32(nil, avFlagMIC))
	}
	b = appendAVPair(b, avChannelBindings, make([]byte, 16))
	b = appendAVPair(b, avTargetName, targetName)
	return appendAVPair(b, avEOL, nil)
}

// appendAVPair appends one AV_PAIR (MS-NLMP section 2.2.2.1). The value
// must fit 16 bits; parsed values and the target name, capped by NewClient,
// always do.
func appendAVPair(b []byte, id uint16, value []byte) []byte {
	b = binary.LittleEndian.AppendUint16(b, id)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(value))) //nolint:gosec // parsed and fixed-size values only
	return append(b, value...)
}
