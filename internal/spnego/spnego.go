package spnego

import (
	"encoding/asn1"
	"errors"
	"fmt"
)

// Object identifiers used in negotiation.
var (
	// oidSPNEGO identifies SPNEGO itself (1.3.6.1.5.5.2, RFC 4178 section
	// 4.2). It frames the initial token.
	oidSPNEGO = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}

	// oidNTLMSSP identifies the NTLM mechanism (MS-SPNG section 4,
	// 1.3.6.1.4.1.311.2.2.10).
	oidNTLMSSP = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}
)

var (
	// errRejected reports that the server ended the negotiation with
	// negState reject (RFC 4178 section 4.2.2).
	errRejected = errors.New("spnego: server rejected the negotiation")

	// errMalformed reports a server token that is not valid DER or does not
	// follow the NegTokenResp or NegTokenInit2 syntax.
	errMalformed = errors.New("spnego: malformed token")

	// errProtocol reports a well-formed token that breaks the negotiation
	// rules: an unexpected supportedMech, negState or field, or a missing
	// responseToken or mechListMIC.
	errProtocol = errors.New("spnego: protocol violation")

	// ErrMechListMIC reports a server mechListMIC that failed verification
	// (RFC 4178 section 5).
	ErrMechListMIC = errors.New("spnego: mechListMIC verification failed")

	// ErrMissingMIC reports a server that completed the exchange without
	// the mechListMIC it asked for with request-mic, which RFC 4178
	// section 5 then requires. It also matches
	// ErrProtocol. SMB servers that map a login to the guest account send
	// none, since a guest session has no key.
	ErrMissingMIC = fmt.Errorf("%w: server completed without the required mechListMIC", errProtocol)
)

// Mechanism is one GSS-API mechanism carried inside SPNEGO, such as NTLM.
// The [Initiator] calls Start once, then Continue for every responseToken the
// server sends, and uses MIC and VerifyMIC for the mechListMIC exchange of
// RFC 4178 section 5. Implementations need not be safe for concurrent use.
type Mechanism interface {
	// OID returns the mechanism's object identifier, offered in mechTypes.
	OID() asn1.ObjectIdentifier

	// Start returns the first mechanism token, sent as the optimistic
	// NegTokenInit.mechToken.
	Start() ([]byte, error)

	// Continue consumes the server's responseToken and returns the next
	// token, or nil when the mechanism has nothing more to send.
	Continue(in []byte) ([]byte, error)

	// SessionKey returns the session key once the context is established,
	// or nil when there is none (anonymous, or not complete).
	SessionKey() []byte

	// MIC returns a mechListMIC over data, or nil and no error when the
	// mechanism has no key; then no MIC is sent.
	MIC(data []byte) ([]byte, error)

	// VerifyMIC checks the server's mechListMIC over data. Without a key it
	// returns nil only if mic is empty.
	VerifyMIC(data, mic []byte) error
}
