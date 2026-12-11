package wire

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	// MaxTransformed is the largest message this package encrypts: what
	// fits in one transport frame with its TRANSFORM_HEADER.
	MaxTransformed = 1<<24 - 1 - TransformHeaderSize

	// TransformHeaderSize is the size of the TRANSFORM_HEADER in bytes.
	TransformHeaderSize = 52

	// transformAADOffset is where the additional authenticated data
	// starts: the header minus ProtocolId and Signature.
	transformAADOffset = 20

	// TransformEncrypted is the only valid Flags/EncryptionAlgorithm
	// value: "encrypted" on 3.1.1, AES-128-CCM on 3.0 and 3.0.2.
	TransformEncrypted uint16 = 0x0001
)

// TransformHeader is the SMB2 TRANSFORM_HEADER.
type TransformHeader struct {
	// Signature is the AEAD tag.
	Signature [16]byte

	// Nonce holds the AEAD nonce in its first 11 (CCM) or 12 (GCM) bytes;
	// the rest is zero.
	Nonce [16]byte

	// OriginalMessageSize is the length of the plaintext message.
	OriginalMessageSize uint32

	// Flags is [TransformEncrypted].
	Flags uint16

	// SessionID names the session whose keys encrypted the message.
	SessionID uint64
}

// AppendTransformHeader appends h to b.
func AppendTransformHeader(b []byte, h *TransformHeader) []byte {
	b = append(b, ProtocolTransform...)
	b = append(b, h.Signature[:]...)
	b = append(b, h.Nonce[:]...)
	b = binary.LittleEndian.AppendUint32(b, h.OriginalMessageSize)
	b = binary.LittleEndian.AppendUint16(b, 0) // Reserved
	b = binary.LittleEndian.AppendUint16(b, h.Flags)
	return binary.LittleEndian.AppendUint64(b, h.SessionID)
}

// DecodeTransformHeader decodes the TRANSFORM_HEADER at the start of msg.
func DecodeTransformHeader(msg []byte) (*TransformHeader, error) {
	if len(msg) < TransformHeaderSize {
		return nil, fmt.Errorf("%w: %d-byte transform header", errShort, len(msg))
	}
	if !bytes.Equal(msg[:4], ProtocolTransform) {
		return nil, fmt.Errorf("smb: transform protocol id % x", msg[:4])
	}
	h := &TransformHeader{
		OriginalMessageSize: binary.LittleEndian.Uint32(msg[36:]),
		Flags:               binary.LittleEndian.Uint16(msg[42:]),
		SessionID:           binary.LittleEndian.Uint64(msg[44:]),
	}
	copy(h.Signature[:], msg[4:20])
	copy(h.Nonce[:], msg[20:36])
	return h, nil
}

// TransformAAD returns the additional authenticated data of an encrypted
// message: its TRANSFORM_HEADER from the Nonce on (section 3.1.4.3).
func TransformAAD(msg []byte) []byte { return msg[transformAADOffset:TransformHeaderSize] }
