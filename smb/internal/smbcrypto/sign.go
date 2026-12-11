package smbcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"github.com/BeatGlow/fs/internal/cmac"
)

// Signing algorithm identifiers, as in MS-SMB2 section 2.2.3.1.7.
const (
	signingHMACSHA256 uint16 = 0x0000
	signingAESCMAC    uint16 = 0x0001
	signingAESGMAC    uint16 = 0x0002
)

// Offsets in the SMB2 header (MS-SMB2 section 2.2.1).
const (
	headerSize      = 64
	flagsOffset     = 16
	messageIDOffset = 24
	signatureOffset = 48
	signatureSize   = 16

	flagSigned = 0x00000008
)

// errBadSignature reports a message whose signature does not verify.
var errBadSignature = errors.New("smb: bad message signature")

// Signer signs and verifies SMB2 messages of one session (MS-SMB2 sections
// 3.1.4.1 and 3.1.5.1). It is not safe for concurrent use.
type Signer struct {
	alg uint16
	mac hash.Hash   // HMAC-SHA256 or CMAC
	gcm cipher.AEAD // GMAC
	sum [sha256.Size]byte
}

// NewSigner returns a [Signer] for alg with key, which is the session key
// for HMAC-SHA256 (2.0.2 and 2.1) and the 16-byte derived signing key for
// AES-CMAC and AES-GMAC (3.x).
func NewSigner(alg uint16, key []byte) (*Signer, error) {
	s := &Signer{alg: alg}
	switch alg {
	case signingHMACSHA256:
		s.mac = hmac.New(sha256.New, key)
	case signingAESCMAC, signingAESGMAC:
		if len(key) != 16 {
			return nil, fmt.Errorf("smb: %d-byte signing key, want 16", len(key))
		}
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		if alg == signingAESCMAC {
			if s.mac, err = cmac.New(b); err != nil {
				return nil, err
			}
		} else if s.gcm, err = cipher.NewGCM(b); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("smb: unknown signing algorithm %#x", alg)
	}
	return s, nil
}

// algorithm returns the signing algorithm identifier.
func (s *Signer) algorithm() uint16 { return s.alg }

// Sign sets SMB2_FLAGS_SIGNED in msg and writes its signature. msg is one
// whole message, from its header to the end of its padding in a compound
// chain. fromServer and cancel select the AES-GMAC nonce bits.
func (s *Signer) Sign(msg []byte, fromServer, cancel bool) error {
	if len(msg) < headerSize {
		return errors.New("smb: message shorter than a header")
	}
	binary.LittleEndian.PutUint32(msg[flagsOffset:], binary.LittleEndian.Uint32(msg[flagsOffset:])|flagSigned)
	sig := s.compute(msg, fromServer, cancel)
	copy(msg[signatureOffset:], sig)
	return nil
}

// Verify checks the signature of msg, which must have SMB2_FLAGS_SIGNED
// set. msg is not modified.
func (s *Signer) Verify(msg []byte, fromServer, cancel bool) error {
	if len(msg) < headerSize || binary.LittleEndian.Uint32(msg[flagsOffset:])&flagSigned == 0 {
		return errBadSignature
	}
	var got [signatureSize]byte
	copy(got[:], msg[signatureOffset:])
	want := s.compute(msg, fromServer, cancel)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return errBadSignature
	}
	return nil
}

// compute returns the signature of msg with its signature field taken as
// zero, without changing msg.
func (s *Signer) compute(msg []byte, fromServer, cancel bool) []byte {
	var zero [signatureSize]byte
	if s.gcm != nil {
		var nonce [12]byte
		copy(nonce[:8], msg[messageIDOffset:messageIDOffset+8])
		var bits uint32
		if fromServer {
			bits |= 1
		}
		if cancel {
			bits |= 2
		}
		binary.LittleEndian.PutUint32(nonce[8:], bits)
		aad := make([]byte, 0, len(msg))
		aad = append(aad, msg[:signatureOffset]...)
		aad = append(aad, zero[:]...)
		aad = append(aad, msg[signatureOffset+signatureSize:]...)
		return s.gcm.Seal(nil, nonce[:], nil, aad)
	}
	s.mac.Reset()
	s.mac.Write(msg[:signatureOffset])
	s.mac.Write(zero[:])
	s.mac.Write(msg[signatureOffset+signatureSize:])
	return s.mac.Sum(s.sum[:0])[:signatureSize]
}
