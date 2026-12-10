// Package spnego encodes and decodes SPNEGO negotiation tokens
// (NegTokenInit and NegTokenResp, RFC 4178 with the changes in MS-SPNG) and
// runs one authentication mechanism through them. The DER encoding uses
// golang.org/x/crypto/cryptobyte.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package spnego
