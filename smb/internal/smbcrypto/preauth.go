package smbcrypto

import "crypto/sha512"

// PreauthHash is the SMB 3.1.1 pre-authentication integrity hash value
// (MS-SMB2 section 3.2.5.2). The zero value is the initial all-zero value.
// Each message of the negotiate and session setup exchange is folded in
// with Add, which sets the value to SHA-512(value || message).
type PreauthHash [sha512.Size]byte

// Add folds msg into h. msg is the whole SMB2 message, from the first byte
// of its header to the last byte received or sent, without the 4-byte
// transport header.
func (h *PreauthHash) Add(msg []byte) {
	d := sha512.New()
	d.Write(h[:])
	d.Write(msg)
	d.Sum(h[:0])
}
