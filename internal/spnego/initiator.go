package spnego

import (
	"encoding/asn1"
	"errors"
	"fmt"
)

// Initiator runs the client side of SPNEGO with a single mechanism. Because
// the mechanism list has one entry, the accepted mechanism is always the
// initiator's first choice, so RFC 4178 section 5 makes the mechListMIC
// exchange optional unless the server answers request-mic. The Initiator
// still sends a mechListMIC whenever the mechanism has a key, as MS-SPNG
// section 3.1.5.1 (note 8) requires once NTLM carries its own MIC. It
// verifies the server's mechListMIC when one comes, but requires one only
// after request-mic: section 5 c) III lets a server complete without it,
// and the macOS SMB server does. With one mechanism offered there is no
// list to downgrade, so the missing MIC protects nothing.
//
// An Initiator is used for one negotiation and is not safe for concurrent
// use.
type Initiator struct {
	mech      Mechanism
	mechTypes []byte // DER MechTypeList, the mechListMIC input

	started   bool // InitToken succeeded
	replies   int  // server tokens processed
	done      bool // server reported accept-completed
	failed    bool // an earlier Step failed; the negotiation is over
	mechDone  bool // Continue returned nil
	micNeeded bool // server answered request-mic
	sentMIC   bool
	gotMIC    bool
}

// NewInitiator returns an [Initiator] that offers m as its only mechanism.
func NewInitiator(m Mechanism) *Initiator {
	return &Initiator{mech: m}
}

// InitToken returns the GSS InitialContextToken wrapping NegTokenInit with
// mechTypes holding m.OID() and mechToken holding m.Start() (RFC 4178
// section 4.2.1). It may be called once.
func (i *Initiator) InitToken() ([]byte, error) {
	if i.started {
		return nil, errors.New("spnego: InitToken called twice")
	}
	types, err := marshalMechTypes([]asn1.ObjectIdentifier{i.mech.OID()})
	if err != nil {
		return nil, fmt.Errorf("spnego: encoding mechTypes: %w", err)
	}
	tok, err := i.mech.Start()
	if err != nil {
		return nil, fmt.Errorf("spnego: starting mechanism: %w", err)
	}
	out, err := marshalInitToken(types, tok)
	if err != nil {
		return nil, fmt.Errorf("spnego: encoding NegTokenInit: %w", err)
	}
	i.mechTypes = types
	i.started = true
	return out, nil
}

// Step consumes a server NegTokenResp. It returns the next client
// NegTokenResp, or nil when there is nothing to send, and whether the server
// reported accept-completed. It fails on negState reject (wrapping
// ErrRejected), a supportedMech other than the offered mechanism, malformed
// tokens, a missing responseToken while the server is still waiting for one,
// and a mechListMIC that fails or is missing when RFC 4178 section 5 or
// MS-SPNG require it. After an error, or once done is true, the negotiation
// is over and further calls fail. A missing mechListMIC fails with
// ErrMissingMIC and done set to true, since the server did complete.
func (i *Initiator) Step(serverToken []byte) (out []byte, done bool, err error) {
	switch {
	case !i.started:
		return nil, false, errors.New("spnego: Step called before InitToken")
	case i.done:
		return nil, false, fmt.Errorf("%w: token after accept-completed", errProtocol)
	case i.failed:
		return nil, false, errors.New("spnego: negotiation already failed")
	}
	out, done, err = i.step(serverToken)
	if err != nil {
		i.failed = true
		return nil, done && errors.Is(err, ErrMissingMIC), err
	}
	i.done = done
	return out, done, nil
}

// Finish ends a negotiation that the outer protocol reports as complete when
// the server's last message carried no SPNEGO token, as an SMB SESSION_SETUP
// response may (MS-SMB2 section 3.2.5.3.1). RFC 4178 section 5 still applies:
// if the server asked for request-mic, the mechanism has a key and no
// mechListMIC came, Finish fails with [ErrMissingMIC]. It also fails before
// [Initiator.InitToken] and after a failed [Initiator.Step]. After Finish, or a
// [Initiator.Step] that returned done, the negotiation is over and Finish
// returns nil again.
func (i *Initiator) Finish() error {
	switch {
	case !i.started:
		return errors.New("spnego: Finish called before InitToken")
	case i.failed:
		return errors.New("spnego: negotiation already failed")
	case i.done:
		return nil
	}
	if !i.gotMIC && i.micNeeded && i.mech.SessionKey() != nil {
		i.failed = true
		return ErrMissingMIC
	}
	i.done = true
	return nil
}

func (i *Initiator) step(serverToken []byte) ([]byte, bool, error) {
	resp, err := parseNegTokenResp(serverToken)
	if err != nil {
		return nil, false, err
	}
	first := i.replies == 0
	i.replies++

	if first {
		// negState is REQUIRED in the first reply (RFC 4178 section 4.2.2).
		if !resp.hasState {
			return nil, false, fmt.Errorf("%w: first reply has no negState", errProtocol)
		}
		if resp.state == stateReject {
			return nil, false, errRejected
		}
		// supportedMech MUST be one of the offered mechanisms. It is
		// syntactically optional; with a single offer its absence is
		// unambiguous, so it is tolerated.
		if resp.supportedMech != nil && !resp.supportedMech.Equal(i.mech.OID()) {
			return nil, false, fmt.Errorf("%w: server selected mechanism %v, offered %v", errProtocol, resp.supportedMech, i.mech.OID())
		}
		if resp.state == stateRequestMIC {
			i.micNeeded = true
		}
	} else {
		// MS-SPNG section 3.3.5: a supportedMech in a later reply is
		// accepted and ignored.
		if resp.hasState && resp.state == stateReject {
			return nil, false, errRejected
		}
		if resp.hasState && resp.state == stateRequestMIC {
			return nil, false, fmt.Errorf("%w: request-mic after the first reply", errProtocol)
		}
	}
	completed := resp.hasState && resp.state == stateAcceptCompleted

	var mechOut []byte
	if resp.responseToken != nil {
		if i.mechDone {
			return nil, false, fmt.Errorf("%w: responseToken after the mechanism finished", errProtocol)
		}
		mechOut, err = i.mech.Continue(resp.responseToken)
		if err != nil {
			return nil, false, fmt.Errorf("spnego: mechanism: %w", err)
		}
		if mechOut == nil {
			i.mechDone = true
			// RFC 4178 section 4.2.2: without negState the state follows
			// the mechanism, which has finished.
			if !resp.hasState {
				completed = true
			}
		}
	} else if !completed && !resp.hasMIC {
		// accept-incomplete, request-mic or an absent state with nothing
		// to act on: the server waits for a token we cannot produce.
		return nil, false, fmt.Errorf("%w: server continues without a responseToken or mechListMIC", errProtocol)
	}

	if resp.hasMIC {
		if i.gotMIC {
			return nil, false, fmt.Errorf("%w: second mechListMIC", errProtocol)
		}
		if err := i.mech.VerifyMIC(i.mechTypes, resp.mechListMIC); err != nil {
			return nil, false, fmt.Errorf("%w: %w", ErrMechListMIC, err)
		}
		i.gotMIC = true
	}

	if completed {
		if mechOut != nil {
			return nil, false, fmt.Errorf("%w: server completed but the mechanism has more to send", errProtocol)
		}
		// RFC 4178 section 5 c): the exchange is required only after
		// request-mic (V); otherwise a server may complete without a
		// mechListMIC (III), even when the initiator sent one.
		// ErrMissingMIC comes with done set, so that a caller that can
		// tell the session is keyless (an SMB guest) may go on.
		keyed := i.mech.SessionKey() != nil
		if !i.gotMIC && keyed && i.micNeeded {
			return nil, true, ErrMissingMIC
		}
		return nil, true, nil
	}

	// Send our mechListMIC once the context is established: with the last
	// mechanism token (section 5 c), or in answer to the server's MIC when
	// the acceptor sent the last token (section 5 b).
	var mic []byte
	if !i.sentMIC && i.mech.SessionKey() != nil && (mechOut != nil || i.gotMIC) {
		mic, err = i.mech.MIC(i.mechTypes)
		if err != nil {
			return nil, false, fmt.Errorf("spnego: computing mechListMIC: %w", err)
		}
		if mic != nil {
			i.sentMIC = true
		}
	}

	switch {
	case mechOut != nil:
		out, err := marshalNegTokenResp(-1, mechOut, mic)
		if err != nil {
			return nil, false, fmt.Errorf("spnego: encoding NegTokenResp: %w", err)
		}
		return out, false, nil
	case mic != nil:
		// Section 5 b) I: a MIC-only reply carries accept-completed.
		out, err := marshalNegTokenResp(stateAcceptCompleted, nil, mic)
		if err != nil {
			return nil, false, fmt.Errorf("spnego: encoding NegTokenResp: %w", err)
		}
		return out, false, nil
	case i.gotMIC && i.sentMIC:
		// Both MICs exchanged; the server may still send a final token.
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("%w: server continues but there is nothing to send", errProtocol)
	}
}
