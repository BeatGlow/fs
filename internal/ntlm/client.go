package ntlm

import (
	"bytes"
	encasn1 "encoding/asn1"
	"errors"
	"fmt"
)

// clientState tracks where a Client is in the three-message exchange
// (MS-NLMP section 1.3.1.1).
type clientState int

const (
	stateInitial    clientState = iota
	stateNegotiated             // NEGOTIATE_MESSAGE sent
	stateDone                   // AUTHENTICATE_MESSAGE sent
)

// anonymousNegotiateFlags are the NegotiateFlags of an anonymous
// NEGOTIATE_MESSAGE.
//
//   - RequestTarget, NegotiateNTLM, NegotiateAlwaysSign and NegotiateUnicode
//     are the flags section 3.1.5.1.1 says the client always sets.
//   - NegotiateExtendedSessionSecurity is set because LM authentication is
//     never used (section 3.1.5.1.1).
//   - NegotiateSign, NegotiateSeal, NegotiateKeyExch, Negotiate128 and
//     Negotiate56 are left out: an anonymous session has no session key and
//     no session security (sections 3.2.5.1.2 and 3.4).
//   - NegotiateVersion is left out: VERSION is for debugging only and its
//     content is an operating system version this library does not have
//     (section 2.2.2.10). The Version field is then all zero.
//   - NegotiateOEM is not offered: the client only speaks Unicode, so a
//     server that does not select Unicode is refused.
//   - NegotiateAnonymous is not set here; it marks the AUTHENTICATE_MESSAGE
//     (section 2.2.2.5, bit J).
const anonymousNegotiateFlags = RequestTarget | NegotiateNTLM | NegotiateAlwaysSign | NegotiateUnicode | NegotiateExtendedSessionSecurity

// Client is the initiator side of NTLMSSP. It implements the
// spnego.Mechanism interface: Start returns the NEGOTIATE_MESSAGE, Continue
// takes the CHALLENGE_MESSAGE and returns the AUTHENTICATE_MESSAGE. A Client
// runs one exchange and is not safe for concurrent use.
type Client struct {
	workstation string

	// The fields below let a password Client (NTLMv2, MIC, key exchange)
	// reuse the same flow: the MIC covers all three messages and the keys
	// derive from the negotiated flags.
	negotiateFlags uint32 // flags sent in NEGOTIATE_MESSAGE
	flags          uint32 // flags sent in AUTHENTICATE_MESSAGE
	state          clientState
	negotiateMsg   []byte
	challengeMsg   []byte
	challenge      *Challenge
	sessionKey     []byte // ExportedSessionKey; nil when anonymous
}

// NewAnonymous returns a Client that authenticates anonymously (MS-NLMP
// section 3.2.5.1.2): an empty user name and NT response, a one-byte zero LM
// response, and no session key or MIC. workstation is sent in the
// AUTHENTICATE_MESSAGE and may be empty.
func NewAnonymous(workstation string) *Client {
	return &Client{workstation: workstation, negotiateFlags: anonymousNegotiateFlags}
}

// OID returns the NTLM mechanism OID.
func (c *Client) OID() encasn1.ObjectIdentifier {
	return OID
}

// Start returns the NEGOTIATE_MESSAGE (MS-NLMP section 3.1.5.1.1). It may be
// called once.
func (c *Client) Start() ([]byte, error) {
	if c.state != stateInitial {
		return nil, errors.New("ntlm: Start called twice")
	}
	c.negotiateMsg = marshalNegotiate(c.negotiateFlags, [8]byte{})
	c.state = stateNegotiated
	return bytes.Clone(c.negotiateMsg), nil
}

// Continue parses the server's CHALLENGE_MESSAGE and returns the
// AUTHENTICATE_MESSAGE (MS-NLMP section 3.1.5.1.2). It may be called once,
// after Start.
func (c *Client) Continue(in []byte) ([]byte, error) {
	switch c.state {
	case stateInitial:
		return nil, errors.New("ntlm: Continue called before Start")
	case stateDone:
		return nil, errors.New("ntlm: unexpected message after AUTHENTICATE_MESSAGE")
	}
	ch, err := ParseChallenge(in)
	if err != nil {
		return nil, err
	}
	// Only Unicode was offered. A server that picks OEM anyway answers an
	// offer that was never made, so the client refuses it.
	if ch.Flags&NegotiateUnicode == 0 {
		return nil, fmt.Errorf("%w: server did not select Unicode", ErrMalformed)
	}
	c.challenge = ch
	c.challengeMsg = bytes.Clone(in)

	// In connection-oriented mode the AUTHENTICATE_MESSAGE carries the
	// flags negotiated by the first two messages (section 2.2.1.3): what
	// the client offered and the server returned.
	c.flags = c.negotiateFlags&ch.Flags | NegotiateAnonymous

	msg := authenticate{
		flags: c.flags,
		// Anonymous: no user, no domain, an empty NT response and LM
		// response Z(1) (sections 3.3.1 and 3.3.2, ComputeResponse
		// special case; section 3.2.5.1.2 then treats the client as
		// ANONYMOUS). No EncryptedRandomSessionKey: without a key there
		// is nothing to exchange.
		lmResponse:  []byte{0},
		workstation: encodeUTF16(c.workstation),
	}
	out, err := msg.marshal()
	if err != nil {
		return nil, err
	}
	c.state = stateDone
	return out, nil
}

// SessionKey returns the ExportedSessionKey once established, or nil. An
// anonymous Client never has one.
func (c *Client) SessionKey() []byte {
	if c.state != stateDone || c.sessionKey == nil {
		return nil
	}
	return append([]byte(nil), c.sessionKey...)
}

// MIC returns a GSS_GetMIC token over data for the SPNEGO mechListMIC, or
// nil and no error when there is no session key, as for an anonymous Client.
func (c *Client) MIC(_ []byte) ([]byte, error) {
	if c.SessionKey() == nil {
		return nil, nil
	}
	return nil, errors.New("ntlm: signing is not implemented")
}

// VerifyMIC checks the server's mechListMIC over data. Without a session key
// it accepts only an empty mic and otherwise fails with ErrNoKey.
func (c *Client) VerifyMIC(_, mic []byte) error {
	if c.SessionKey() == nil {
		if len(mic) == 0 {
			return nil
		}
		return fmt.Errorf("%w: cannot verify a %d-byte mechListMIC", ErrNoKey, len(mic))
	}
	return errors.New("ntlm: signing is not implemented")
}

// Challenge returns the server's decoded CHALLENGE_MESSAGE once Continue has
// parsed it, or nil before that.
func (c *Client) Challenge() *Challenge {
	return c.challenge
}
