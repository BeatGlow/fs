package smbtest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // NTLM is defined in terms of MD5
	"crypto/rc4" //nolint:gosec // NTLM key exchange uses RC4
	"crypto/sha256"
	"crypto/sha512"
	"strings"
	"testing"

	"golang.org/x/crypto/md4" //nolint:staticcheck,gosec // the NT hash is MD4
)

// This file is a test-side NTLMv2 initiator with the SPNEGO mechListMIC and
// SMB2 signing, written from [MS-NLMP] 3.1.5.1.2, 3.3.2 and 3.4,
// RFC 4178 and [MS-SMB2] 3.1.4 separately from the server code. Its
// AES-CMAC comes from the server (cmacAES), which TestCMAC checks against
// RFC 4493 on its own.

// tHMACMD5 returns HMAC-MD5(key, parts...).
func tHMACMD5(key []byte, parts ...[]byte) []byte {
	m := hmac.New(md5.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// tRC4 encrypts data with a fresh RC4 key.
func tRC4(t *testing.T, key, data []byte) []byte {
	t.Helper()
	c, err := rc4.NewCipher(key) //nolint:gosec // RC4K of [MS-NLMP] 6
	if err != nil {
		t.Fatalf("rc4.NewCipher: %v", err)
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

// tNTOWFv2 is NTOWFv2 ([MS-NLMP] 3.3.2).
func tNTOWFv2(password, user, domain string) []byte {
	h := md4.New() //nolint:gosec // NTOWFv2 is defined with MD4
	h.Write(u16le(password))
	return tHMACMD5(h.Sum(nil), u16le(strings.ToUpper(user)+domain))
}

// tKDF is the [MS-SMB2] 3.1.4.2 KDF with L = 128.
func tKDF(key []byte, label, context string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte{0, 0, 0, 1})
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write([]byte(context))
	m.Write([]byte{0, 0, 0, 0x80})
	return m.Sum(nil)[:16]
}

// tSign computes the [MS-SMB2] 3.1.4.1 signature of msg with its
// Signature field zeroed. alg is 0 (HMAC-SHA256), 1 (AES-CMAC) or 2
// (AES-GMAC).
func tSign(alg uint16, key, msg []byte, fromServer bool) []byte {
	m := bytes.Clone(msg)
	clear(m[48:64])
	switch alg {
	case 0:
		h := hmac.New(sha256.New, key)
		h.Write(m)
		return h.Sum(nil)[:16]
	case 2:
		b, err := aes.NewCipher(key)
		if err != nil {
			panic(err)
		}
		g, err := cipher.NewGCM(b)
		if err != nil {
			panic(err)
		}
		nonce := append(bytes.Clone(m[24:32]), 0, 0, 0, 0)
		if fromServer {
			nonce[8] = 1
		} else if le16.Uint16(m[12:]) == 0x000C {
			nonce[8] = 2
		}
		return g.Seal(nil, nonce, nil, m)
	default:
		s := cmacAES(key, m)
		return s[:]
	}
}

// tSignMsg sets SMB2_FLAGS_SIGNED in a request and signs it.
func tSignMsg(alg uint16, key, msg []byte) {
	le16.PutUint32(msg[16:], le16.Uint32(msg[16:])|0x8)
	copy(msg[48:64], tSign(alg, key, msg, false))
}

// checkSigned fails the test unless the response message is signed with
// key.
func checkSigned(t *testing.T, alg uint16, key, msg []byte) {
	t.Helper()
	if le16.Uint32(msg[16:])&0x8 == 0 {
		t.Fatalf("response to command %#x is not flagged as signed", le16.Uint16(msg[12:]))
	}
	if want := tSign(alg, key, msg, true); !bytes.Equal(msg[48:64], want) {
		t.Fatalf("response signature %x, want %x", msg[48:64], want)
	}
}

// negTokenRespFields decodes a NegTokenResp (RFC 4178 4.2.2) into its
// negState (-1 when absent), responseToken and mechListMIC.
func negTokenRespFields(t *testing.T, tok []byte) (state int, rt, mic []byte) {
	t.Helper()
	tag, c, _ := readTLV(t, tok)
	if tag != 0xa1 {
		t.Fatalf("NegTokenResp tag %#x", tag)
	}
	_, seq, _ := readTLV(t, c)
	state = -1
	for len(seq) > 0 {
		var f []byte
		tag, f, seq = readTLV(t, seq)
		_, v, _ := readTLV(t, f)
		switch tag {
		case 0xa0:
			state = int(v[0])
		case 0xa2:
			rt = v
		case 0xa3:
			mic = v
		}
	}
	return state, rt, mic
}

// mechMIC values for login.mechMIC.
const (
	mechMICNone = iota
	mechMICGood
	mechMICBad
)

// login describes one NTLMv2 logon attempt.
type login struct {
	user, domain, password string
	keyDomain              *string // domain used for the response key; nil uses domain
	noKeyExch              bool
	noSign                 bool // leave NTLMSSP_NEGOTIATE_SIGN out
	mic                    bool // set MsvAvFlags MIC-present and the AUTHENTICATE MIC
	corruptMIC             bool
	mechMIC                int
	krbFirst               bool // offer Kerberos before NTLM: three legs
	secMode                byte // SESSION_SETUP SecurityMode
	ntv1                   bool // send a 24-byte NT response
	dropEncKey             bool // KEY_EXCH without EncryptedRandomSessionKey
}

// loginResult is what the test client learned from a logon.
type loginResult struct {
	final      resp   // the last SESSION_SETUP response
	exported   []byte // ExportedSessionKey
	preauth    []byte // the session's preauthentication hash before the final response (3.1.1)
	serverMIC  []byte // mechListMIC in the final response
	mechList   []byte
	negFlags   uint32
	challenges int // CHALLENGE_MESSAGEs received
}

// tDial negotiates dialect with the signing algorithms algs (3.1.1 only;
// nil sends no signing context) and returns the client and the
// connection's preauthentication hash.
func tDial(t *testing.T, s *Server, dialect uint16, algs []uint16) (*client, []byte) {
	t.Helper()
	k, h, _ := tDialCiphers(t, s, dialect, 0x44, algs, nil)
	return k, h
}

// tDialCiphers is tDial with the client's Capabilities and, on 3.1.1, an
// SMB2_ENCRYPTION_CAPABILITIES context offering ciphers (nil sends none).
// resp is the NEGOTIATE response.
func tDialCiphers(t *testing.T, s *Server, dialect uint16, caps uint32, algs, ciphers []uint16) (*client, []byte, negResp) {
	t.Helper()
	k := &client{t: t, c: mustDial(t, s), dialect: dialect}
	ctxs := []testContext{preauthCtx(1)}
	if algs != nil {
		ctxs = append(ctxs, idsCtx(0x0008, algs...))
	}
	if ciphers != nil {
		ctxs = append(ctxs, idsCtx(0x0002, ciphers...))
	}
	req := negReq{dialects: []uint16{dialect}, caps: caps, contexts: ctxs}.build()
	raw := roundTrip(t, k.c, req)
	r := parseResp(t, raw)
	if r.status != 0 || r.dialect != dialect {
		t.Fatalf("negotiate %#x = status %#x dialect %#x", dialect, r.status, r.dialect)
	}
	k.mid = 1
	h := sha512.Sum512(append(make([]byte, 64), req...))
	h = sha512.Sum512(append(h[:], raw...))
	return k, h[:], r
}

// logon runs an NTLMv2 logon through SPNEGO on k, whose connection hash is
// connHash, and returns the outcome. It stops at the first response that
// is neither MORE_PROCESSING_REQUIRED nor the end of the exchange.
func (k *client) logon(l login, connHash []byte) loginResult {
	t := k.t
	t.Helper()
	var res loginResult
	hash := bytes.Clone(connHash)
	step := func(token []byte) resp {
		m := k.msg(CommandSessionSetup, setupBody(token, l.secMode))
		raw := roundTrip(t, k.c, m)
		r := decodeResp(t, raw)
		h := sha512.Sum512(append(hash, m...))
		hash = h[:]
		res.preauth = bytes.Clone(hash)
		if r.status == StatusMoreProcessingRequired {
			h = sha512.Sum512(append(hash, raw...))
			hash = h[:]
			k.sid = r.sessionID
		}
		return r
	}

	flags := uint32(0x00000010 | 0x20000000 | 0x40000000) // SIGN, 128, KEY_EXCH
	if l.noKeyExch {
		flags &^= 0x40000000
	}
	if l.noSign {
		flags &^= 0x00000010
	}
	neg := ntlmNegotiate(flags)
	mechs := [][]byte{ntlmOID}
	if l.krbFirst {
		mechs = [][]byte{krbOID, ntlmOID}
	}
	var oids [][]byte
	for _, m := range mechs {
		oids = append(oids, tlv(0x06, m))
	}
	res.mechList = tlv(0x30, oids...)

	var r resp
	if l.krbFirst {
		r = step(initToken(mechs, []byte("krb5 token")))
		if r.status != StatusMoreProcessingRequired {
			res.final = r
			return res
		}
		r = step(respToken(neg))
	} else {
		r = step(initToken(mechs, neg))
	}
	if r.status != StatusMoreProcessingRequired {
		res.final = r
		return res
	}
	_, buf := secBuf(t, r)
	_, challenge, _ := negTokenRespFields(t, buf)
	res.challenges++
	serverChallenge := challenge[24:32]
	negFlags := le16.Uint32(challenge[20:])
	res.negFlags = negFlags
	tiLen, tiOff := int(le16.Uint16(challenge[40:])), int(le16.Uint32(challenge[44:]))
	ti := challenge[tiOff : tiOff+tiLen]
	if !bytes.HasSuffix(ti, []byte{0, 0, 0, 0}) {
		t.Fatalf("TargetInfo %x does not end with MsvAvEOL", ti)
	}
	pairs := bytes.Clone(ti[:len(ti)-4])
	if l.mic {
		pairs = append(pairs, 0x06, 0, 4, 0, 0x02, 0, 0, 0) // MsvAvFlags: MIC present
	}
	pairs = append(pairs, 0, 0, 0, 0)

	keyDomain := l.domain
	if l.keyDomain != nil {
		keyDomain = *l.keyDomain
	}
	key := tNTOWFv2(l.password, l.user, keyDomain)
	clientChallenge := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	temp := []byte{1, 1, 0, 0, 0, 0, 0, 0}
	temp = append(temp, 0x00, 0x80, 0x3e, 0xd5, 0xde, 0xb1, 0x9d, 0x01) // Time: any FILETIME
	temp = append(temp, clientChallenge...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, pairs...)
	temp = append(temp, 0, 0, 0, 0)
	proof := tHMACMD5(key, serverChallenge, temp)
	nt := append(bytes.Clone(proof), temp...)
	if l.ntv1 {
		nt = nt[:24]
	}
	baseKey := tHMACMD5(key, proof)
	exported := baseKey
	var encKey []byte
	if negFlags&0x40000000 != 0 {
		exported = []byte("0123456789abcdef")
		encKey = tRC4(t, baseKey, exported)
		if l.dropEncKey {
			encKey = nil
		}
	}
	res.exported = exported

	auth := make([]byte, 88)
	copy(auth, "NTLMSSP\x00")
	le16.PutUint32(auth[8:], 3)
	field := func(off int, data []byte) {
		le16.PutUint16(auth[off:], u16(len(data)))
		le16.PutUint16(auth[off+2:], u16(len(data)))
		le16.PutUint32(auth[off+4:], u32(len(auth)))
		auth = append(auth, data...)
	}
	field(12, make([]byte, 24)) // LmChallengeResponse Z(24) with a timestamp (3.1.5.1.2)
	field(20, nt)
	field(28, u16le(l.domain))
	field(36, u16le(l.user))
	field(44, u16le("TESTPC"))
	field(52, encKey)
	le16.PutUint32(auth[60:], negFlags)
	if l.mic {
		mic := tHMACMD5(exported, neg, challenge, auth)
		if l.corruptMIC {
			mic[0] ^= 1
		}
		copy(auth[72:88], mic)
	}

	fields := [][]byte{tlv(0xa2, tlv(0x04, auth))}
	if l.mechMIC != mechMICNone {
		sig := ntlmSig(t, exported, res.mechList, true)
		if l.mechMIC == mechMICBad {
			sig[5] ^= 0x80
		}
		fields = append(fields, tlv(0xa3, tlv(0x04, sig)))
	}
	r = step(tlv(0xa1, tlv(0x30, fields...)))
	res.final = r
	if r.status == 0 {
		_, buf := secBuf(t, r)
		_, _, res.serverMIC = negTokenRespFields(t, buf)
	}
	return res
}

// ntlmSig is the NTLMSSP_MESSAGE_SIGNATURE of msg with extended session
// security, key exchange, 128-bit keys and sequence number 0 ([MS-NLMP]
// 3.4.4.2, 3.4.5.2, 3.4.5.3).
func ntlmSig(t *testing.T, exported, msg []byte, fromClient bool) []byte {
	t.Helper()
	dir := "server-to-client"
	if fromClient {
		dir = "client-to-server"
	}
	signKey := md5.Sum(append(bytes.Clone(exported), "session key to "+dir+" signing key magic constant\x00"...)) //nolint:gosec // SIGNKEY
	sealKey := md5.Sum(append(bytes.Clone(exported), "session key to "+dir+" sealing key magic constant\x00"...)) //nolint:gosec // SEALKEY
	checksum := tRC4(t, sealKey[:], tHMACMD5(signKey[:], []byte{0, 0, 0, 0}, msg)[:8])
	sig := []byte{1, 0, 0, 0}
	sig = append(sig, checksum...)
	return append(sig, 0, 0, 0, 0)
}

// setupBody is a SESSION_SETUP request body (2.2.5) with SecurityMode.
func setupBody(token []byte, secMode byte) []byte {
	b := sessionSetupBody(token)
	b[3] = secMode
	return b
}

// signingKey returns the key and algorithm the client derives for a user
// session ([MS-SMB2] 3.2.5.3.1, 3.1.4.1): alg is the 3.1.1 signing
// algorithm negotiated, or -1 when none was.
func signingKey(dialect uint16, alg int, r loginResult) ([]byte, uint16) {
	sessionKey := r.exported[:16]
	switch dialect {
	case Dialect202, Dialect210:
		return sessionKey, 0
	case Dialect300, Dialect302:
		return tKDF(sessionKey, "SMB2AESCMAC\x00", "SmbSign\x00"), 1
	}
	if alg < 0 {
		alg = 1
	}
	return tKDF(sessionKey, "SMBSigningKey\x00", string(r.preauth)), uint16(alg) //nolint:gosec // 0 to 2
}
