package smbtest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
)

// This file holds the SMB2 signing primitives of [MS-SMB2] 3.1.4.1 and the
// key derivation of 3.1.4.2. They are written for the server only and share
// no code with the client's packages, so that a mistake on one side does not
// hide the same mistake on the other.

// kdf derives a 128-bit key with the SP 800-108 counter-mode KDF of
// [MS-SMB2] 3.1.4.2: PRF HMAC-SHA256, r = 32 and L = 128. See kdfBits.
func kdf(key, label, context []byte) []byte {
	return kdfBits(key, label, context, 128)
}

// kdfBits derives a key of bits bits (128 or 256) with the SP 800-108
// counter-mode KDF of [MS-SMB2] 3.1.4.2: PRF HMAC-SHA256 and r = 32. One
// PRF block of 256 bits covers both lengths, so the counter i is always 1.
// label and context are passed with their terminating NUL already appended
// where 3.3.5.5.3 counts it. The fixed input of SP 800-108 5.1 is
// [i]_32 || Label || 0x00 || Context || [L]_32, both integers big-endian.
func kdfBits(key, label, context []byte, bits int) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte{0, 0, 0, 1})
	m.Write(label)
	m.Write([]byte{0})
	m.Write(context)
	m.Write([]byte{0, 0, byte(bits >> 8), byte(bits)}) //nolint:gosec // bits is 128 or 256
	return m.Sum(nil)[:bits/8]
}

// cmacAES returns the AES-CMAC of msg under key (RFC 4493 2.4). key must be
// 16, 24 or 32 bytes long.
func cmacAES(key, msg []byte) [16]byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("smbtest: bad CMAC key length") // callers pass 16-byte keys
	}
	// Subkeys (RFC 4493 2.3).
	var l, k1, k2 [16]byte
	block.Encrypt(l[:], l[:])
	k1 = dbl(l)
	k2 = dbl(k1)

	var x [16]byte
	n := len(msg)
	full := n > 0 && n%16 == 0
	blocks := (n + 15) / 16
	if blocks == 0 {
		blocks = 1
	}
	for i := range blocks - 1 {
		subtle.XORBytes(x[:], x[:], msg[16*i:16*i+16])
		block.Encrypt(x[:], x[:])
	}
	var last [16]byte
	rest := msg[16*(blocks-1):]
	if full {
		subtle.XORBytes(last[:], rest, k1[:])
	} else {
		copy(last[:], rest)
		last[len(rest)] = 0x80
		subtle.XORBytes(last[:], last[:], k2[:])
	}
	subtle.XORBytes(x[:], x[:], last[:])
	block.Encrypt(x[:], x[:])
	return x
}

// dbl multiplies b by x in GF(2^128) with the RFC 4493 2.3 polynomial: a
// left shift by one bit, then an XOR of Rb = 0x87 into the last byte if the
// bit shifted out was set.
func dbl(b [16]byte) [16]byte {
	var out [16]byte
	carry := b[0] >> 7
	for i := range 15 {
		out[i] = b[i]<<1 | b[i+1]>>7
	}
	out[15] = b[15]<<1 ^ 0x87*carry
	return out
}

// signer computes SMB2 message signatures for one session ([MS-SMB2]
// 3.1.4.1).
type signer struct {
	algorithm uint16 // SigningHMACSHA256, SigningAESCMAC or SigningAESGMAC
	key       []byte // Session.SessionKey for HMAC-SHA256, else Session.SigningKey
}

// newSigner returns the signer for a session on a connection that
// negotiated dialect and, for 3.1.1, the signing algorithm alg (sawAlg is
// false when the client sent no SMB2_SIGNING_CAPABILITIES context).
// sessionKey is Session.SessionKey and preauth the session's
// PreauthIntegrityHashValue (3.1.1 only).
func newSigner(dialect uint16, alg uint16, sawAlg bool, sessionKey, preauth []byte) *signer {
	switch dialect {
	case Dialect202, Dialect210:
		// 3.1.4.1 step 3: HMAC-SHA256 keyed with the session key.
		return &signer{algorithm: SigningHMACSHA256, key: sessionKey}
	case Dialect311:
		// 3.3.5.5.3 step 7.
		key := kdf(sessionKey, []byte("SMBSigningKey\x00"), preauth)
		if !sawAlg {
			alg = SigningAESCMAC // 3.1.4.1 step 2: no SigningAlgorithmId
		}
		return &signer{algorithm: alg, key: key}
	default: // 3.0 and 3.0.2
		return &signer{algorithm: SigningAESCMAC, key: kdf(sessionKey, []byte("SMB2AESCMAC\x00"), []byte("SmbSign\x00"))}
	}
}

// signature computes the signature of msg (one message of a chain,
// padding included) as 3.1.4.1 describes. The Signature field of msg is
// treated as zero. For AES-GMAC, fromServer sets the role bit of the nonce
// and a CANCEL request from the client sets the cancel bit.
func (s *signer) signature(msg []byte, fromServer bool) [16]byte {
	m := make([]byte, len(msg))
	copy(m, msg)
	clear(m[48:64])
	var sig [16]byte
	switch s.algorithm {
	case SigningHMACSHA256:
		h := hmac.New(sha256.New, s.key)
		h.Write(m)
		copy(sig[:], h.Sum(nil))
	case SigningAESGMAC:
		block, err := aes.NewCipher(s.key)
		if err != nil {
			panic("smbtest: bad GMAC key length") // kdf returns 16 bytes
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			panic(err) // a 12-byte nonce and 16-byte tag are the defaults
		}
		// 3.1.4.1: MessageId, then a 32-bit field whose bit 0 is set by
		// the server and bit 1 for a CANCEL request.
		nonce := make([]byte, 12)
		copy(nonce, m[24:32])
		if fromServer {
			nonce[8] |= 1
		}
		if le.Uint16(m[12:]) == CommandCancel && !fromServer {
			nonce[8] |= 2
		}
		copy(sig[:], gcm.Seal(nil, nonce, nil, m))
	default:
		sig = cmacAES(s.key, m)
	}
	return sig
}

// sign writes the signature of msg into its header and sets
// SMB2_FLAGS_SIGNED.
func (s *signer) sign(msg []byte) {
	le.PutUint32(msg[16:], le.Uint32(msg[16:])|flagSigned)
	sig := s.signature(msg, true)
	copy(msg[48:64], sig[:])
}

// verify reports whether the request msg carries a valid signature.
func (s *signer) verify(msg []byte) bool {
	sig := s.signature(msg, false)
	return subtle.ConstantTimeCompare(sig[:], msg[48:64]) == 1
}

// preauthHash returns SHA-512(prev || msg), one step of the
// preauthentication integrity hash ([MS-SMB2] 3.3.5.4 and 3.3.5.5.3).
func preauthHash(prev [64]byte, msg []byte) [64]byte {
	h := sha512.New()
	h.Write(prev[:])
	h.Write(msg)
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out
}
