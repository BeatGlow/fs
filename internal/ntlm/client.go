package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rc4" //nolint:gosec // MS-NLMP requires RC4; it stays inside this package
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"time"
)

// clientState tracks where a [Client] is in the three-message exchange
// (MS-NLMP section 1.3.1.1).
type clientState int

const (
	stateInitial    clientState = iota
	stateNegotiated             // NEGOTIATE_MESSAGE sent
	stateDone                   // AUTHENTICATE_MESSAGE sent, or Continue failed
)

// anonymousNegotiateFlags are the NegotiateFlags of an anonymous
// NEGOTIATE_MESSAGE.
//
//   - RequestTarget, [NegotiateNTLM], [NegotiateAlwaysSign] and [NegotiateUnicode]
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
const anonymousNegotiateFlags = requestTarget | NegotiateNTLM | NegotiateAlwaysSign | NegotiateUnicode | negotiateExtendedSessionSecurity

// passwordNegotiateFlags are the NegotiateFlags of an NTLMv2
// NEGOTIATE_MESSAGE: the anonymous set plus session security.
//
//   - NegotiateSign asks for a session key for signing (section 2.2.2.5,
//     bit D). The mechListMIC needs the signing keys, and SMB signing needs
//     the session key.
//   - NegotiateSeal asks for message confidentiality (bit E). The client
//     never seals data and would work without it; it is offered as the
//     section 4.2.4 example does, so the server sees the usual flag set.
//     The sealing keys are derived either way: the mechListMIC encrypts its
//     checksum with one once keys are exchanged (section 3.4.4.2).
//   - Negotiate128 and Negotiate56 are set because bits E and U say a client
//     that sets SEAL SHOULD set both when supported; the server returns the
//     strongest it shares (bit W).
//   - NegotiateKeyExch: bit V says the capability SHOULD be used; the
//     ExportedSessionKey is then random instead of derived from the
//     password (section 3.1.5.1.2).
//   - NegotiateTargetInfo is not set: bit S only says the server populated
//     TargetInfo in its CHALLENGE_MESSAGE. NegotiateVersion stays off for
//     the reason given for anonymousNegotiateFlags; the MIC field sits at a
//     fixed offset either way (section 2.2.1.3).
const passwordNegotiateFlags = anonymousNegotiateFlags | negotiateSign | negotiateSeal | negotiate128 | negotiate56 | negotiateKeyExch

// Credentials for an NTLMv2 login.
type Credentials struct {
	// User is the account name. It is upper-cased for the NT response key
	// (MS-NLMP section 3.3.2) and sent as typed.
	User string

	// Domain is the account's domain (UserDom), or empty for an account
	// local to the server.
	Domain string

	// Password is the account's password. An empty password is valid: the
	// NT hash of the empty string is used, which is how a guest account
	// usually logs in.
	Password string
}

// String returns Domain\User, or User without a domain. The password is
// never included.
func (c Credentials) String() string {
	if c.Domain == "" {
		return c.User
	}
	return c.Domain + `\` + c.User
}

// GoString keeps the password out of %#v.
func (c Credentials) GoString() string {
	return fmt.Sprintf("ntlm.Credentials{User:%q, Domain:%q, Password:<redacted>}", c.User, c.Domain)
}

// Client is the initiator side of NTLMSSP. It implements the
// spnego.Mechanism interface: Start returns the NEGOTIATE_MESSAGE, Continue
// takes the CHALLENGE_MESSAGE and returns the AUTHENTICATE_MESSAGE. A Client
// runs one exchange and is not safe for concurrent use.
type Client struct {
	workstation string

	// targetName is the UTF-16LE SPN sent as MsvAvTargetName by an NTLMv2
	// Client, possibly empty.
	targetName []byte

	// user and domain are set for an NTLMv2 Client. responseKeyNT is NTOWFv2 of
	// the password, which itself is never stored; it is cleared once
	// [Client.Continue] has used it. password marks an NTLMv2 Client even after
	// that.
	password      bool
	user          string
	domain        string
	responseKeyNT []byte

	// clock and rand are [time.Now] and [crypto/rand.Reader]. Tests replace
	// them to reproduce the MS-NLMP section 4.2.4 example.
	clock func() time.Time
	rand  io.Reader

	negotiateFlags uint32 // flags sent in NEGOTIATE_MESSAGE
	flags          uint32 // flags sent in AUTHENTICATE_MESSAGE
	state          clientState
	negotiateMsg   []byte
	challengeMsg   []byte
	challenge      *challengeMessage
	sessionKey     []byte // ExportedSessionKey; nil when anonymous

	// Session security state (MS-NLMP section 3.4.1). The sealing keys
	// seed a fresh RC4 handle for every mechListMIC, as MS-SPNG section
	// 3.3.5.1 restores the handle after each one. Sequence numbers count
	// per direction from 0 (section 3.4.4).
	clientSigningKey []byte
	serverSigningKey []byte
	clientSealingKey []byte
	serverSealingKey []byte
	keyExch          bool
	clientSeqNum     uint32
	serverSeqNum     uint32
}

// NewAnonymous returns a [Client] that authenticates anonymously (MS-NLMP
// section 3.2.5.1.2): an empty user name and NT response, a one-byte zero LM
// response, and no session key or MIC. workstation is sent in the
// AUTHENTICATE_MESSAGE and may be empty.
func NewAnonymous(workstation string) *Client {
	return &Client{workstation: workstation, negotiateFlags: anonymousNegotiateFlags}
}

// NewClient returns a [Client] that logs in with NTLMv2 and extended session
// security (MS-NLMP sections 3.1.5.1 and 3.3.2), sends a MIC over the three
// messages and exchanges a random session key. workstation is sent in the
// AUTHENTICATE_MESSAGE and may be empty.
//
// targetName is the service principal name of the server the caller means
// to reach, such as "cifs/nas.local" for SMB, built from the name the user
// gave rather than from anything the server sent. It is sent as
// MsvAvTargetName inside the NTLMv2 response, which the password proof
// covers, so a server that relays the response to another server cannot
// make it name that other server (MS-NLMP sections 2.2.2.1 and 3.1.5.1.2).
// An empty targetName sends an empty MsvAvTargetName. Continue fails if
// targetName is longer than 1024 UTF-16 code units.
//
// An empty User and Password is the anonymous special case of MS-NLMP
// section 3.3.2, so NewClient then returns [NewAnonymous](workstation). A
// guest login is a user name such as "guest" with an empty password.
//
// The password is reduced to its NTOWFv2 hash here and not kept.
func NewClient(c Credentials, workstation, targetName string) *Client {
	if c.User == "" && c.Password == "" {
		return NewAnonymous(workstation)
	}
	return &Client{
		workstation:    workstation,
		targetName:     encodeUTF16(targetName),
		password:       true,
		user:           c.User,
		domain:         c.Domain,
		responseKeyNT:  ntowfv2(c.Password, c.User, c.Domain),
		negotiateFlags: passwordNegotiateFlags,
	}
}

// String describes the Client without secrets.
func (c *Client) String() string {
	if !c.password {
		return "ntlm.Client(anonymous)"
	}
	return "ntlm.Client(" + Credentials{User: c.user, Domain: c.domain}.String() + ")"
}

// GoString keeps the keys out of %#v.
func (c *Client) GoString() string {
	return c.String()
}

// OID returns the NTLM mechanism OID.
func (c *Client) OID() asn1.ObjectIdentifier {
	return oidNTLM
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
// after [Client.Start].
//
// An NTLMv2 Client refuses, with ErrUnsupported, a server that does not
// select extended session security and signing, or whose TargetInfo lacks
// MsvAvNbComputerName or MsvAvNbDomainName (section 3.1.5.1.2 makes the
// latter a logon failure when integrity is requested). It refuses a
// TargetInfo that would make the AUTHENTICATE_MESSAGE larger than
// MaxMessageSize.
func (c *Client) Continue(in []byte) ([]byte, error) {
	switch c.state {
	case stateInitial:
		return nil, errors.New("ntlm: Continue called before Start")
	case stateDone:
		return nil, errors.New("ntlm: unexpected message after AUTHENTICATE_MESSAGE")
	}
	ch, err := parseChallenge(in)
	if err != nil {
		return nil, err
	}
	// Only Unicode was offered. A server that picks OEM anyway answers an
	// offer that was never made, so the client refuses it.
	if ch.Flags&NegotiateUnicode == 0 {
		return nil, fmt.Errorf("%w: server did not select Unicode", errMalformed)
	}
	c.challenge = ch
	c.challengeMsg = bytes.Clone(in)

	if c.password {
		return c.authenticateV2(ch)
	}

	// In connection-oriented mode the AUTHENTICATE_MESSAGE carries the
	// flags negotiated by the first two messages (section 2.2.1.3): what
	// the client offered and the server returned.
	c.flags = c.negotiateFlags&ch.Flags | negotiateAnonymous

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

// authenticateV2 builds the NTLMv2 AUTHENTICATE_MESSAGE of section
// 3.1.5.1.2 and derives the session keys. Whatever the outcome, the
// response key is cleared and the Client is done: a failed exchange is not
// retried with the same Client.
func (c *Client) authenticateV2(ch *challengeMessage) ([]byte, error) {
	defer func() {
		clear(c.responseKeyNT)
		c.responseKeyNT = nil
		c.state = stateDone
	}()
	if c.responseKeyNT == nil {
		return nil, errors.New("ntlm: credentials already used")
	}

	// Section 3.1.5.1.2: the client MUST check that the server's choices
	// are strong enough. Signing keys exist only with extended session
	// security (section 3.4.5.2), and a server MUST return SIGN when the
	// client sent it (section 2.2.2.5, bit D).
	if ch.Flags&negotiateExtendedSessionSecurity == 0 {
		return nil, fmt.Errorf("%w: server did not select extended session security", errUnsupported)
	}
	if ch.Flags&negotiateSign == 0 {
		return nil, fmt.Errorf("%w: server did not select signing", errUnsupported)
	}
	_, hasComputer := ch.Lookup(avNbComputerName)
	_, hasDomain := ch.Lookup(avNbDomainName)
	if !hasComputer || !hasDomain {
		return nil, fmt.Errorf("%w: TargetInfo lacks MsvAvNbComputerName or MsvAvNbDomainName", errUnsupported)
	}
	if len(c.targetName) > 2*maxTargetName {
		return nil, fmt.Errorf("ntlm: target name is %d bytes, limit %d", len(c.targetName), 2*maxTargetName)
	}
	c.flags = c.negotiateFlags & ch.Flags

	avPairs := clientAVPairs(ch.targetInfo, c.targetName)
	user := encodeUTF16(c.user)
	domain := encodeUTF16(c.domain)
	workstation := encodeUTF16(c.workstation)
	const (
		lmSize   = 24 // LMv2_RESPONSE or Z(24), section 2.2.2.4
		tempSize = 32 // temp without ServerName: 28 bytes before, Z(4) after
		keySize  = 16
	)
	size := authenticateSize + len(domain) + len(user) + len(workstation) + lmSize + keySize + tempSize + len(avPairs) + keySize
	if size > maxMessageSize {
		return nil, fmt.Errorf("%w: AUTHENTICATE_MESSAGE would be %d bytes, limit %d", errMalformed, size, maxMessageSize)
	}

	r := c.rand
	if r == nil {
		r = rand.Reader
	}
	var clientChallenge [8]byte
	if _, err := io.ReadFull(r, clientChallenge[:]); err != nil {
		return nil, fmt.Errorf("ntlm: reading random client challenge: %w", err)
	}

	// Time is the server's MsvAvTimestamp when present, otherwise the
	// current time (section 3.1.5.1.2).
	var timestamp [8]byte
	serverTime, hasTime := ch.Lookup(avTimestamp)
	if hasTime {
		copy(timestamp[:], serverTime)
	} else {
		now := time.Now
		if c.clock != nil {
			now = c.clock
		}
		timestamp = filetime(now())
	}

	// ComputeResponse, section 3.3.2.
	temp := ntlmv2Temp(timestamp, clientChallenge, avPairs)
	ntProofStr := hmacMD5(c.responseKeyNT, ch.serverChallenge[:], temp)
	ntResponse := append(bytes.Clone(ntProofStr), temp...)
	var lmResponse []byte
	if hasTime {
		// With a server timestamp the client SHOULD send Z(24) instead
		// of the LMv2 response (section 3.1.5.1.2).
		lmResponse = make([]byte, lmSize)
	} else {
		lmResponse = append(hmacMD5(c.responseKeyNT, ch.serverChallenge[:], clientChallenge[:]), clientChallenge[:]...)
	}
	sessionBaseKey := hmacMD5(c.responseKeyNT, ntProofStr)
	// With NTLMv2, KXKEY is the SessionBaseKey (section 3.4.5.1).
	keyExchangeKey := sessionBaseKey
	defer clear(sessionBaseKey)

	var exportedSessionKey, encryptedKey []byte
	if c.flags&negotiateKeyExch != 0 && c.flags&(negotiateSign|negotiateSeal) != 0 {
		exportedSessionKey = make([]byte, keySize)
		if _, err := io.ReadFull(r, exportedSessionKey); err != nil {
			return nil, fmt.Errorf("ntlm: reading random session key: %w", err)
		}
		encryptedKey = rc4K(keyExchangeKey, exportedSessionKey)
	} else {
		exportedSessionKey = bytes.Clone(keyExchangeKey)
	}

	msg := authenticate{
		flags:                     c.flags,
		lmResponse:                lmResponse,
		ntResponse:                ntResponse,
		domain:                    domain,
		user:                      user,
		workstation:               workstation,
		encryptedRandomSessionKey: encryptedKey,
	}
	out, err := msg.marshal()
	if err != nil {
		return nil, err
	}
	// The MIC covers the three messages with the MIC field zero (section
	// 3.1.5.1.2); marshal left it zero.
	mic := hmacMD5(exportedSessionKey, c.negotiateMsg, c.challengeMsg, out)
	copy(out[micOffset:micOffset+16], mic)

	c.sessionKey = exportedSessionKey
	c.keyExch = c.flags&negotiateKeyExch != 0
	c.clientSigningKey = signKey(c.flags, exportedSessionKey, true)
	c.serverSigningKey = signKey(c.flags, exportedSessionKey, false)
	c.clientSealingKey = sealKey(c.flags, exportedSessionKey, true)
	c.serverSealingKey = sealKey(c.flags, exportedSessionKey, false)
	return out, nil
}

// SessionKey returns the ExportedSessionKey once established, or nil. An
// anonymous Client never has one.
func (c *Client) SessionKey() []byte {
	if c.state != stateDone || c.sessionKey == nil {
		return nil
	}
	return bytes.Clone(c.sessionKey)
}

// MIC returns a GSS_GetMIC token over data for the SPNEGO mechListMIC
// (MS-NLMP section 3.4.4.2), or nil and no error when there is no session
// key, as for an anonymous Client. The token is signed with the client
// signing key and the next client sequence number, which starts at 0.
func (c *Client) MIC(data []byte) ([]byte, error) {
	if c.SessionKey() == nil {
		return nil, nil
	}
	sig := c.signature(c.clientSigningKey, c.clientSealingKey, c.clientSeqNum, data)
	c.clientSeqNum++
	return sig[:], nil
}

// VerifyMIC checks the server's mechListMIC over data, a GSS_VerifyMIC with
// the server signing key and the next server sequence number (MS-NLMP
// sections 3.4.4 and 3.4.4.2). A mismatch wraps ErrBadMIC and does not
// advance the sequence number. Without a session key it accepts only an
// empty mic and otherwise fails with ErrNoKey.
func (c *Client) VerifyMIC(data, mic []byte) error {
	if c.SessionKey() == nil {
		if len(mic) == 0 {
			return nil
		}
		return fmt.Errorf("%w: cannot verify a %d-byte mechListMIC", errNoKey, len(mic))
	}
	if len(mic) != 16 {
		return fmt.Errorf("%w: %d bytes, want 16", errBadMIC, len(mic))
	}
	want := c.signature(c.serverSigningKey, c.serverSealingKey, c.serverSeqNum, data)
	if !hmac.Equal(want[:], mic) {
		return errBadMIC
	}
	c.serverSeqNum++
	return nil
}

// signature computes the NTLMSSP_MESSAGE_SIGNATURE for one direction. MS-SPNG
// sections 3.2.5.1 and 3.3.5.1 restore the RC4 handle after each
// mechListMIC, so every call starts from a handle fresh from the sealing
// key.
func (c *Client) signature(signingKey, sealingKey []byte, seqNum uint32, data []byte) [16]byte {
	var handle *rc4.Cipher
	if c.keyExch {
		var err error
		handle, err = rc4.NewCipher(sealingKey) //nolint:gosec // RC4 is MS-NLMP's sealing cipher
		if err != nil {
			// Sealing keys are 16-byte MD5 digests.
			panic("ntlm: " + err.Error())
		}
	}
	return mac(handle, signingKey, seqNum, data)
}
