// Package cmac implements the CMAC message authentication code.
//
// It follows RFC 4493 and works over a block cipher with 16-byte blocks, such
// as AES. SMB 3.x signs with AES-128-CMAC (MS-SMB2 section 3.1.4.1); neither
// the standard library nor golang.org/x/crypto exports it.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package cmac
