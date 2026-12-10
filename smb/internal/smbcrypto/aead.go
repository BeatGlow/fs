package smbcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/BeatGlow/fs/internal/ccm"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Encryption key labels and contexts (MS-SMB2 section 3.2.5.3.1). The
// client encrypts with the "client to server" key and decrypts with the
// "server to client" key.
var (
	labelEncryption30  = []byte("SMB2AESCCM\x00")
	contextEncrypt30   = []byte("ServerIn \x00")
	contextDecrypt30   = []byte("ServerOut\x00")
	labelEncrypt311    = []byte("SMBC2SCipherKey\x00")
	labelDecrypt311    = []byte("SMBS2CCipherKey\x00")
	errUnknownCipher   = errors.New("smb: unknown cipher")
	errNonceExhausted  = errors.New("smb: encryption nonces exhausted")
	errBadTransform    = errors.New("smb: bad encrypted message")
	transformTagLength = 16
)

// cipherKeyBits returns the key size in bits of cipher id, or 0 for an
// unknown one.
func cipherKeyBits(id uint16) int {
	switch id {
	case wire.CipherAES128CCM, wire.CipherAES128GCM:
		return 128
	case wire.CipherAES256CCM, wire.CipherAES256GCM:
		return 256
	}
	return 0
}

// CipherName returns the name of cipher id.
func CipherName(id uint16) string {
	switch id {
	case wire.CipherAES128CCM:
		return "AES-128-CCM"
	case wire.CipherAES128GCM:
		return "AES-128-GCM"
	case wire.CipherAES256CCM:
		return "AES-256-CCM"
	case wire.CipherAES256GCM:
		return "AES-256-GCM"
	}
	return fmt.Sprintf("cipher %#04x", id)
}

// newAEAD returns the AEAD of cipher id with key: AES-CCM with an 11-byte
// nonce or AES-GCM with a 12-byte nonce, both with a 16-byte tag (section
// 2.2.41).
func newAEAD(id uint16, key []byte) (cipher.AEAD, error) {
	bits := cipherKeyBits(id)
	if bits == 0 {
		return nil, fmt.Errorf("%w %#04x", errUnknownCipher, id)
	}
	if len(key)*8 != bits {
		return nil, fmt.Errorf("smb: %d-byte key for %s", len(key), CipherName(id))
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if id == wire.CipherAES128CCM || id == wire.CipherAES256CCM {
		return ccm.New(b, 11, transformTagLength)
	}
	return cipher.NewGCM(b)
}

// EncryptionKeys derives the client's encryption and decryption keys
// (section 3.2.5.3.1) from the session key. fullKey is the whole GSS
// session key, used by 256-bit ciphers; sessionKey is its first 16 bytes,
// zero-padded. preauth is the session's preauth hash on 3.1.1.
func EncryptionKeys(dialect wire.Dialect, id uint16, sessionKey, fullKey []byte, preauth *PreauthHash) (enc, dec []byte) {
	bits := cipherKeyBits(id)
	if dialect != wire.Dialect311 {
		return KDF(sessionKey, labelEncryption30, contextEncrypt30, 128),
			KDF(sessionKey, labelEncryption30, contextDecrypt30, 128)
	}
	key := sessionKey
	if bits == 256 {
		key = fullKey
	}
	return KDF(key, labelEncrypt311, preauth[:], bits), KDF(key, labelDecrypt311, preauth[:], bits)
}

// Crypter encrypts requests and decrypts responses of one session (section
// 3.1.4.3 and 3.2.5.1.1.1). It is safe for concurrent use.
type Crypter struct {
	id        uint16
	sessionID uint64
	seal      cipher.AEAD
	open      cipher.AEAD

	mu    sync.Mutex
	nonce uint64 // last nonce used; never repeats within the session
}

// NewCrypter returns a Crypter for session sessionID with cipher id.
func NewCrypter(id uint16, sessionID uint64, enc, dec []byte) (*Crypter, error) {
	seal, err := newAEAD(id, enc)
	if err != nil {
		return nil, err
	}
	open, err := newAEAD(id, dec)
	if err != nil {
		return nil, err
	}
	return &Crypter{id: id, sessionID: sessionID, seal: seal, open: open}, nil
}

// Cipher returns the cipher id.
func (c *Crypter) Cipher() uint16 { return c.id }

// Seal appends msg, encrypted, with its TRANSFORM_HEADER to dst.
func (c *Crypter) Seal(dst, msg []byte) ([]byte, error) {
	if len(msg) > wire.MaxTransformed {
		return nil, fmt.Errorf("smb: %d-byte message to encrypt", len(msg))
	}
	c.mu.Lock()
	if c.nonce == ^uint64(0) {
		c.mu.Unlock()
		return nil, errNonceExhausted
	}
	c.nonce++
	n := c.nonce
	c.mu.Unlock()
	h := wire.TransformHeader{
		OriginalMessageSize: uint32(len(msg)), //nolint:gosec // checked above
		Flags:               wire.TransformEncrypted,
		SessionID:           c.sessionID,
	}
	// A counter in the low bytes: unique for the session, whose keys no
	// other session shares.
	binary.LittleEndian.PutUint64(h.Nonce[:], n)
	start := len(dst)
	dst = wire.AppendTransformHeader(dst, &h)
	nonce := h.Nonce[:c.seal.NonceSize()]
	dst = c.seal.Seal(dst, nonce, msg, wire.TransformAAD(dst[start:]))
	// Seal appended ciphertext||tag; the tag goes into Signature.
	tagAt := len(dst) - transformTagLength
	copy(dst[start+4:start+20], dst[tagAt:])
	return dst[:tagAt], nil
}

// Open checks and decrypts the encrypted message msg (section
// 3.2.5.1.1.1) and returns the plaintext. Any failure matches
// ErrBadTransform and must end the connection.
func (c *Crypter) Open(msg []byte) ([]byte, error) {
	h, err := wire.DecodeTransformHeader(msg)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errBadTransform, err)
	case len(msg) == wire.TransformHeaderSize:
		return nil, fmt.Errorf("%w: empty", errBadTransform)
	case h.Flags != wire.TransformEncrypted:
		return nil, fmt.Errorf("%w: flags %#04x", errBadTransform, h.Flags)
	case h.SessionID != c.sessionID:
		return nil, fmt.Errorf("%w: session %#x, want %#x", errBadTransform, h.SessionID, c.sessionID)
	case int(h.OriginalMessageSize) != len(msg)-wire.TransformHeaderSize:
		return nil, fmt.Errorf("%w: OriginalMessageSize %d for %d bytes", errBadTransform, h.OriginalMessageSize, len(msg)-wire.TransformHeaderSize)
	}
	ns := c.open.NonceSize()
	for _, b := range h.Nonce[ns:] {
		if b != 0 && ns == 12 {
			// GCM: Reserved MUST be zero (section 2.2.41).
			return nil, fmt.Errorf("%w: nonce padding", errBadTransform)
		}
	}
	ct := make([]byte, 0, len(msg)-wire.TransformHeaderSize+transformTagLength)
	ct = append(ct, msg[wire.TransformHeaderSize:]...)
	ct = append(ct, h.Signature[:]...)
	plain, err := c.open.Open(ct[:0], h.Nonce[:ns], ct, wire.TransformAAD(msg))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errBadTransform, err)
	}
	return plain, nil
}
