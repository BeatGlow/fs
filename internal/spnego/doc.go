// Package spnego implements SPNEGO negotiation for one authentication
// mechanism.
//
// It encodes and decodes the NegTokenInit and NegTokenResp tokens of RFC 4178,
// with the changes in MS-SPNG. The DER encoding uses
// [golang.org/x/crypto/cryptobyte].
//
// An [Initiator] offers a single [Mechanism], sends its first token in the
// NegTokenInit, and passes the server's responseTokens to it until the server
// reports accept-completed. When the mechanism has a session key, the
// Initiator sends a mechListMIC and verifies the server's when one comes. It
// requires one only when the server answered request-mic (RFC 4178
// section 5). HintMechs reads the NegTokenInit2 hint a server puts
// in its SMB2 NEGOTIATE response.
//
// Server tokens are untrusted: they are capped at MaxTokenSize and must be
// DER.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package spnego
