// Package cmac implements AES-CMAC (RFC 4493), the message authentication
// code that SMB 3.0 and later use for signing. Neither the standard library
// nor golang.org/x/crypto exports one.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package cmac
