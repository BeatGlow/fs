// Package ccm implements AES-CCM (RFC 3610) as a [crypto/cipher.AEAD]. SMB
// 3.x uses it with an 11-byte nonce and a 16-byte tag. Neither the standard
// library nor golang.org/x/crypto provides CCM.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package ccm
