// Package ntlm implements the client side of NTLM authentication.
//
// It builds and reads the NEGOTIATE, CHALLENGE and AUTHENTICATE messages of
// MS-NLMP. [Client] satisfies the
// [github.com/BeatGlow/fs/internal/spnego.Mechanism] interface, so SPNEGO can
// carry it.
//
// [NewAnonymous] logs in anonymously (MS-NLMP section 3.2.5.1.2), with no
// session key. [NewClient] logs in with a password using NTLMv2 and extended
// session security: it sends a MIC over the three messages, exchanges a
// random session key, and signs and verifies the SPNEGO mechListMIC. NTLM
// requires MD4, MD5 and RC4. Those weak primitives are used here and nowhere
// else in the module.
//
// Server messages are untrusted: ParseChallenge caps the message at
// MaxMessageSize, bounds-checks every payload field and limits the AV_PAIR
// list, and a Client refuses a CHALLENGE_MESSAGE whose AUTHENTICATE_MESSAGE
// would exceed MaxMessageSize. The password is reduced to its NTOWFv2 hash
// when the Client is created, and no secret appears in errors or in a
// String result of a [Client] or [Credentials].
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package ntlm
