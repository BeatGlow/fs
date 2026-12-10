package smbcrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// Labels and contexts of the key derivations in MS-SMB2 section 3.2.5.3.1.
// Each includes its terminating NUL, as the section counts it in the
// buffer size.
var (
	LabelSigning30   = []byte("SMB2AESCMAC\x00")
	ContextSigning30 = []byte("SmbSign\x00")
	LabelSigning311  = []byte("SMBSigningKey\x00")
)

// KDF derives a key of bits bits (a multiple of 8) from key with the
// SP 800-108 counter-mode KDF that MS-SMB2 section 3.1.4.2 specifies:
// PRF HMAC-SHA256, a 32-bit counter (r = 32) and the input
//
//	[i]32 || label || 0x00 || context || [L]32
//
// for i = 1, 2, ... with integers big-endian.
func KDF(key, label, context []byte, bits int) []byte {
	n := bits / 8
	out := make([]byte, 0, n+sha256.Size)
	var ctr, l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(bits)) //nolint:gosec // callers pass 128 or 256
	mac := hmac.New(sha256.New, key)
	for i := uint32(1); len(out) < n; i++ {
		binary.BigEndian.PutUint32(ctr[:], i)
		mac.Reset()
		mac.Write(ctr[:])
		mac.Write(label)
		mac.Write([]byte{0})
		mac.Write(context)
		mac.Write(l[:])
		out = mac.Sum(out)
	}
	return out[:n]
}
