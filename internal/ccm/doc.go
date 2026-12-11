// Package ccm implements CCM mode (RFC 3610, NIST SP 800-38C) over a block
// cipher with 16-byte blocks, such as AES, as a [crypto/cipher.AEAD]. SMB
// 3.x encrypts with AES-128-CCM and AES-256-CCM using an 11-byte nonce and a
// 16-byte tag (MS-SMB2 section 2.2.41). Neither the standard library nor
// golang.org/x/crypto provides CCM.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package ccm
