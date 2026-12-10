// Package ntlm implements the client side of NTLM authentication with
// NTLMv2 responses (MS-NLMP): the NEGOTIATE, CHALLENGE and AUTHENTICATE
// messages, the MIC and the session key exchange.
//
// NTLM requires MD4, MD5 and RC4. Those weak primitives are used here and
// nowhere else in the module.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package ntlm
