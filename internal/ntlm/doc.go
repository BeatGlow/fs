// Package ntlm implements the client side of NTLM authentication (MS-NLMP):
// the NEGOTIATE, CHALLENGE and AUTHENTICATE messages. Client satisfies the
// spnego.Mechanism interface, so SPNEGO can carry it.
//
// Only anonymous authentication (MS-NLMP section 3.2.5.1.2) is implemented
// so far. NTLMv2 responses, the MIC and the session key exchange will follow;
// the Client already keeps the three messages and the negotiated flags they
// need. NTLM requires MD4, MD5 and RC4. Those weak primitives will be used
// here and nowhere else in the module.
//
// Server messages are untrusted: ParseChallenge caps the message at
// MaxMessageSize, bounds-checks every payload field and limits the AV_PAIR
// list.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package ntlm
