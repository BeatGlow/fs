package smbtest

import (
	"crypto/aes"
	"crypto/cipher"
	"slices"
	"strings"
)

// SMB 3.x encryption: the SMB2 TRANSFORM_HEADER ([MS-SMB2] 2.2.41), the
// session keys of 3.3.5.5.3 steps 10 and 11, decryption of requests
// (3.3.5.2.1.1), encryption of responses (3.3.4.1.4, 3.1.4.3) and the
// checks that reject unencrypted requests (3.3.5.2.9, 3.3.5.2.11).

const (
	transformHeaderSize    = 52     // 2.2.41
	transformFlagEncrypted = 0x0001 // 2.2.41 Flags/EncryptionAlgorithm
	sessionFlagEncryptData = 0x0004 // 2.2.6 SMB2_SESSION_FLAG_ENCRYPT_DATA
	shareFlagEncryptData   = 0x8000 // 2.2.10 SMB2_SHAREFLAG_ENCRYPT_DATA
	aeadTagSize            = 16     // the Signature field
)

// isTransform reports whether msg starts with the TRANSFORM_HEADER
// ProtocolId 0xFD 'S' 'M' 'B'.
func isTransform(msg []byte) bool {
	return len(msg) >= 4 && msg[0] == 0xFD && msg[1] == 'S' && msg[2] == 'M' && msg[3] == 'B'
}

// sealer holds a session's encryption state: Session.EncryptionKey (enc,
// server to client) and Session.DecryptionKey (dec, client to server) as
// AEADs, and the counter that makes response nonces unique.
type sealer struct {
	cipher uint16 // the CipherId the keys are for
	enc    cipher.AEAD
	dec    cipher.AEAD
	nonce  uint64 // the last nonce counter used
}

// newSealer derives a session's encryption and decryption keys
// (3.3.5.5.3 step 11) for a connection that negotiated dialect and, on
// 3.1.1, cipherID. 3.0 and 3.0.2 always use AES-128-CCM. sessionKey is
// the full key from the authentication protocol (Session.FullSessionKey;
// its first 16 bytes are Session.SessionKey) and preauth is
// Session.PreauthIntegrityHashValue.
func newSealer(dialect, cipherID uint16, sessionKey, preauth []byte) *sealer {
	encLabel, decLabel := "SMB2AESCCM\x00", "SMB2AESCCM\x00"
	encCtx, decCtx := []byte("ServerOut\x00"), []byte("ServerIn \x00")
	if dialect == Dialect311 {
		encLabel, decLabel = "SMBS2CCipherKey\x00", "SMBC2SCipherKey\x00"
		encCtx, decCtx = preauth, preauth
	} else {
		cipherID = CipherAES128CCM
	}
	// 3.1.4.2: L is 256 for the 256-bit ciphers, which also take
	// Session.FullSessionKey as the key derivation key.
	key, bits := sessionKey[:min(16, len(sessionKey))], 128
	if cipherID == CipherAES256CCM || cipherID == CipherAES256GCM {
		key, bits = sessionKey, 256
	}
	return &sealer{
		cipher: cipherID,
		enc:    newAEAD(cipherID, kdfBits(key, []byte(encLabel), encCtx, bits)),
		dec:    newAEAD(cipherID, kdfBits(key, []byte(decLabel), decCtx, bits)),
	}
}

// newAEAD returns the AEAD of a cipher ID (2.2.3.1.2): CCM with an 11-byte
// nonce (RFC 4309) or GCM with a 12-byte nonce, both with 16-byte tags.
// key is 16 or 32 bytes from kdfBits.
func newAEAD(cipherID uint16, key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("smbtest: bad AES key length") // kdfBits returns 16 or 32 bytes
	}
	var a cipher.AEAD
	switch cipherID {
	case CipherAES128CCM, CipherAES256CCM:
		a, err = newCCM(block, 11, aeadTagSize)
	default:
		a, err = cipher.NewGCM(block)
	}
	if err != nil {
		panic(err) // the parameters above are valid
	}
	return a
}

// seal wraps msg in a TRANSFORM_HEADER for session sid as 3.1.4.3
// describes. The nonce is a counter: its first 8 bytes are the counter
// little-endian and the rest, the Reserved bytes included, is zero.
func (s *sealer) seal(sid uint64, msg []byte) []byte {
	s.nonce++
	n := s.enc.NonceSize()
	out := make([]byte, transformHeaderSize, transformHeaderSize+len(msg)+aeadTagSize)
	copy(out, "\xfdSMB")
	le.PutUint64(out[20:], s.nonce)
	le.PutUint32(out[36:], len32(len(msg)))
	le.PutUint16(out[42:], transformFlagEncrypted)
	le.PutUint64(out[44:], sid)
	// The additional data is the header after Signature: Nonce,
	// OriginalMessageSize, Reserved, Flags and SessionId.
	sealed := s.enc.Seal(nil, out[20:20+n], msg, out[20:transformHeaderSize])
	body := len(sealed) - aeadTagSize
	copy(out[4:20], sealed[body:])
	return append(out, sealed[:body]...)
}

// open decrypts and authenticates a TRANSFORM_HEADER message with the
// session's decryption key. ok is false if the tag does not match.
func (s *sealer) open(msg []byte) (plain []byte, ok bool) {
	n := s.dec.NonceSize()
	ct := make([]byte, 0, len(msg)-transformHeaderSize+aeadTagSize)
	ct = append(append(ct, msg[transformHeaderSize:]...), msg[4:20]...)
	plain, err := s.dec.Open(ct[:0], msg[20:20+n], ct, msg[20:transformHeaderSize])
	return plain, err == nil
}

// openTransform applies 3.3.5.2.1.1 to a frame that starts with the
// TRANSFORM_HEADER ProtocolId. It returns the decrypted message and the
// session named by the header (Request.TransformSessionId). ok is false
// if the connection must be closed: no cipher on the connection, a frame
// no longer than the header, Flags other than 1, an unknown session, an
// anonymous or guest session (SHOULD<259>), a session without keys, a tag
// that does not verify, an OriginalMessageSize other than the decrypted
// size, or a decrypted message that is not an SMB2 message (a nested
// transform or a compressed message, which the server does not support).
// The checks on the decrypted headers are in checkTransformChain.
func (c *conn) openTransform(msg []byte) (plain []byte, sess *session, ok bool) {
	if c.cipher == 0 || len(msg) <= transformHeaderSize {
		return nil, nil, false
	}
	if le.Uint16(msg[42:]) != transformFlagEncrypted {
		return nil, nil, false
	}
	sess = c.sessions[le.Uint64(msg[44:])]
	if sess == nil || sess.anonymous || sess.guest || sess.sealer == nil {
		return nil, nil, false
	}
	plain, ok = sess.sealer.open(msg)
	if !ok || uint64(le.Uint32(msg[36:])) != uint64(len(plain)) {
		return nil, nil, false
	}
	if len(plain) < 4 || plain[0] != 0xFE || plain[1] != 'S' || plain[2] != 'M' || plain[3] != 'B' {
		return nil, nil, false
	}
	return plain, sess, true
}

// checkTransformChain applies the 3.3.5.2.1.1 checks on the SMB2 headers
// of a decrypted message: the first request is not related and names the
// transform's session, and every later unrelated request names it too.
// (splitChain has already checked sizes and 8-byte alignment.)
func checkTransformChain(headers []header, sid uint64) bool {
	for i, h := range headers {
		related := h.flags&flagRelated != 0
		if i == 0 && (related || h.sessionID != sid) {
			return false
		}
		if i > 0 && !related && h.sessionID != sid {
			return false
		}
	}
	return true
}

// encryptionFor returns the session whose keys must encrypt the response to
// a request (3.3.4.1.4), or nil if it goes out in the clear. cmd, sid and
// tid are the response's command, SessionId and TreeId; tsess is the
// transform session of an encrypted request. Anonymous and guest sessions
// have no keys, so their responses are never encrypted.
func (c *conn) encryptionFor(cmd uint16, sid uint64, tid uint32, tsess *session) *session {
	if c.cipher == 0 {
		return nil
	}
	if tsess != nil {
		return tsess // Request.IsEncrypted
	}
	sess := c.sessions[sid]
	if sess == nil || sess.sealer == nil || cmd == CommandSessionSetup {
		return nil
	}
	if sess.encryptData {
		return sess
	}
	if tr := sess.trees[tid]; cmd != CommandTreeConnect && tr != nil && tr.encrypt {
		return sess
	}
	return nil
}

// treeDenied applies the encryption checks of 3.3.5.2.11 to a request on
// tree tr: true means STATUS_ACCESS_DENIED. On a 3.x connection that can
// encrypt, a server that implements 3.1.1 requires encryption on shares
// with Share.EncryptData, and one that implements only 3.0 or 3.0.2 does
// so when RejectUnencryptedAccess is also set and either the share or the
// server (global EncryptData) requires it. On a 3.x connection that cannot
// encrypt, RejectUnencryptedAccess denies every request to such a share,
// or to any share under global EncryptData.
func (c *conn) treeDenied(tr *tree, encrypted bool) bool {
	o := &c.s.opts
	if c.dialect < Dialect300 {
		return false
	}
	reject := !o.AllowUnencrypted
	required := o.EncryptData || tr.encrypt
	if c.cipher == 0 {
		return required && reject
	}
	if encrypted {
		return false
	}
	if slices.Contains(o.Dialects, Dialect311) {
		return tr.encrypt
	}
	return required && reject
}

// sessionDenied applies the encryption check of 3.3.5.2.9: a request of a
// session with Session.EncryptData that did not come encrypted fails with
// STATUS_ACCESS_DENIED.
func sessionDenied(sess *session, encrypted bool) bool {
	return sess.encryptData && !encrypted
}

// shareEncrypted reports whether Options.EncryptShares names the share
// (Share.EncryptData).
func (o *Options) shareEncrypted(name string) bool {
	return slices.ContainsFunc(o.EncryptShares, func(s string) bool { return strings.EqualFold(s, name) })
}
