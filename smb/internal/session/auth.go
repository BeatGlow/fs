package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/BeatGlow/fs/internal/spnego"
	"github.com/BeatGlow/fs/smb/internal/smbcrypto"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// maxSetupRounds bounds the SESSION_SETUP exchange; NTLM needs two.
const maxSetupRounds = 8

// ErrEncryptionRequired means the server requires encryption for the
// session or share, which this version of the client cannot do yet.
var ErrEncryptionRequired = errors.New("smb session: server requires encryption")

// ErrSigningUnavailable means signing was required but the session cannot
// be signed: the server made it a guest or anonymous session, or the
// mechanism produced no key.
var ErrSigningUnavailable = errors.New("smb session: signing required but the session has no key")

// Session is an authenticated SMB2 session on a connection.
type Session struct {
	conn *Conn

	// ID is the SessionId the server assigned.
	ID uint64

	// Flags are the SessionFlags of the final SESSION_SETUP response.
	Flags uint16

	// SigningAlgorithm is the algorithm the session is signed with, or -1
	// for an unsigned (guest or anonymous) session.
	SigningAlgorithm int

	// Cipher is the cipher of the session's encryption keys, or 0 when it
	// has none (2.x, no shared cipher, guest or anonymous).
	Cipher uint16

	// Encrypted is set when every request of the session is encrypted:
	// the server set SMB2_SESSION_FLAG_ENCRYPT_DATA or the configuration
	// requires encryption. Trees can also be encrypted on their own.
	Encrypted bool

	// Weak is set by the caller for a session whose keys the server's
	// signature cannot vouch for, such as a login with an empty password
	// (the keys derive from public values). The session layer never sets
	// or reads it.
	Weak bool
}

// IsGuest reports whether the server mapped the session to its guest
// account.
func (s *Session) IsGuest() bool { return s.Flags&wire.SessionFlagIsGuest != 0 }

// IsAnonymous reports whether the session is a null session.
func (s *Session) IsAnonymous() bool { return s.Flags&wire.SessionFlagIsNull != 0 }

// Signed reports whether the session's messages are signed.
func (s *Session) Signed() bool { return s.SigningAlgorithm >= 0 }

// Conn returns the connection the session runs on.
func (s *Session) Conn() *Conn { return s.conn }

// SessionSetup authenticates a new session with mech, wrapped in SPNEGO
// (MS-SMB2 sections 3.2.4.2.3 and 3.2.5.3). A rejected login is returned
// as a [*StatusError] for SESSION_SETUP, for example STATUS_LOGON_FAILURE.
//
// A session with a key (a user login) signs every request and requires a
// valid signature on every response, the final SESSION_SETUP response
// included, on every dialect. The one exception is an unsigned final
// response flagged guest or null, which makes an unsigned session. Guest
// and anonymous sessions are unsigned, and fail with [ErrSigningUnavailable]
// when Config.RequireSigning is set.
func (c *Conn) SessionSetup(ctx context.Context, mech spnego.Mechanism) (*Session, error) {
	n := c.Negotiated()
	if n == nil {
		return nil, errors.New("smb session: SESSION_SETUP before NEGOTIATE")
	}
	ini := spnego.NewInitiator(mech)
	tok, err := ini.InitToken()
	if err != nil {
		return nil, fmt.Errorf("session setup: %w", err)
	}
	secMode := uint8(wire.SigningEnabled)
	if c.cfg.RequireSigning {
		secMode = uint8(wire.SigningRequired)
	}
	// Section 3.2.5.3.1: the 3.1.1 session hash starts from the
	// connection's and takes in every SESSION_SETUP request and every
	// response except the final one.
	preauth := n.Preauth
	var sid uint64
	for range maxSetupRounds {
		req := &wire.SessionSetupRequest{SecurityMode: secMode, Token: tok}
		resp, sent, err := c.roundTrip(ctx, &Request{
			Command:   wire.CmdSessionSetup,
			SessionID: sid,
			Body: func(b []byte, base int) ([]byte, error) {
				return wire.AppendSessionSetupRequest(b, base, req)
			},
		})
		if err != nil {
			return nil, fmt.Errorf("session setup: %w", err)
		}
		h := resp.Header
		if h.SessionID == 0 || (sid != 0 && h.SessionID != sid) {
			return nil, fmt.Errorf("%w: SESSION_SETUP response for session %#x (want %#x)", ErrProtocol, h.SessionID, sid)
		}
		sid = h.SessionID
		preauth.Add(sent)
		r, err := wire.DecodeSessionSetupResponse(resp.Msg)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		var out []byte
		done := false
		// missingMIC is set when the server asked for a mechListMIC and
		// completed without one. A server that maps the login to guest
		// or null has no key and so sends none, but the session flags
		// that say so cannot be trusted yet: finishSession decides once
		// it has looked at the signature.
		var missingMIC error
		switch {
		case len(r.Token) > 0:
			out, done, err = ini.Step(r.Token)
			if errors.Is(err, spnego.ErrMissingMIC) && h.Status == wire.StatusSuccess {
				missingMIC, err = err, nil
			}
		case h.Status == wire.StatusSuccess:
			// No final token: SPNEGO never sees the end of the exchange,
			// so the request-mic rule is checked here.
			err = ini.Finish()
			if errors.Is(err, spnego.ErrMissingMIC) {
				missingMIC, err = err, nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("session setup: %w", err)
		}
		if h.Status == wire.StatusMoreProcessingRequired {
			if len(out) == 0 {
				return nil, fmt.Errorf("%w: server wants more but SPNEGO has nothing to send", ErrProtocol)
			}
			preauth.Add(resp.Msg)
			tok = out
			continue
		}
		// STATUS_SUCCESS. The final token, if any, must have completed
		// SPNEGO; an empty one is accepted (MS-SMB2 section 3.2.5.3.1).
		if len(r.Token) > 0 && !done {
			return nil, fmt.Errorf("%w: SESSION_SETUP succeeded before SPNEGO completed", ErrProtocol)
		}
		s := &Session{conn: c, ID: sid, Flags: r.SessionFlags, SigningAlgorithm: -1}
		if err := c.finishSession(s, mech, &preauth, resp, missingMIC); err != nil {
			s.logoffQuietly()
			return nil, err
		}
		return s, nil
	}
	return nil, fmt.Errorf("%w: SESSION_SETUP did not finish in %d rounds", ErrProtocol, maxSetupRounds)
}

// finishSession applies the rules of MS-SMB2 section 3.2.5.3.1 to a
// finished login: whether the session is usable, its signing key, and the
// signature of the final response. missingMIC is the SPNEGO error for a
// server that asked for a mechListMIC and sent none, or nil.
//
// The session flags come from the server and mean nothing until the
// signature over them is checked, so a keyed login is judged in this
// order:
//
//   - A signed final response is verified first. A server signs it only
//     for a session that is neither guest nor null (MS-SMB2 section
//     3.3.5.5.3, step 12), and it can only sign with the key of the user's
//     password, so a valid signature next to IS_GUEST or IS_NULL is a
//     contradiction and fails with [ErrProtocol]. So does a missing
//     mechListMIC the server asked for.
//   - An unsigned final response must carry IS_GUEST or IS_NULL: step 12
//     makes the server sign every other one, on every dialect. Without
//     either flag it fails with [ErrProtocol].
//   - An unsigned response with IS_GUEST or IS_NULL makes an unsigned
//     session, as for a mechanism without a key. That is how a server that
//     maps a bad password to guest answers. Anyone on the path can forge
//     such a response, but smb refuses a guest session for a user login
//     and the refusal is final (the provider is not asked again), so the
//     forgery gains no access and collects no further attempt. A refused
//     answer carries [ErrUnsignedGuest] next to the reason (encryption or
//     signing) that made the session unusable.
func (c *Conn) finishSession(s *Session, mech spnego.Mechanism, preauth *smbcrypto.PreauthHash, final *Response, missingMIC error) error {
	n := c.Negotiated()
	key := mech.SessionKey()
	signed := final.Header.Flags&wire.FlagSigned != 0
	weak := s.IsGuest() || s.IsAnonymous()
	switch {
	case len(key) == 0:
		// A mechanism without a key logged in anonymously, whatever flags
		// the server sets: Samba does not always flag an anonymous login
		// as null. The caller checks that user logins come out signed.
		return c.unsignedSession(s)
	case !signed && weak:
		// A keyed login answered without a signature: say so before the
		// encryption and signing checks, which would hide it.
		if err := c.unsignedSession(s); err != nil {
			return fmt.Errorf("%w: %w", ErrUnsignedGuest, err)
		}
		return nil
	case !signed:
		return fmt.Errorf("%w: final SESSION_SETUP response is not signed", ErrProtocol)
	}
	var sessionKey [16]byte // first 16 bytes, zero-padded
	copy(sessionKey[:], key)
	var signKey []byte
	switch {
	case n.Dialect == wire.Dialect311:
		signKey = smbcrypto.KDF(sessionKey[:], smbcrypto.LabelSigning311, preauth[:], 128)
	case n.Dialect.Is3():
		signKey = smbcrypto.KDF(sessionKey[:], smbcrypto.LabelSigning30, smbcrypto.ContextSigning30, 128)
	default:
		signKey = sessionKey[:]
	}
	sg, err := smbcrypto.NewSigner(n.SigningAlgorithm, signKey)
	if err != nil {
		return err
	}
	if err := sg.Verify(final.Msg, true, false); err != nil {
		return fmt.Errorf("%w: final SESSION_SETUP response: %w", ErrProtocol, err)
	}
	if weak {
		return fmt.Errorf("%w: signed SESSION_SETUP response claims a guest or null session", ErrProtocol)
	}
	if missingMIC != nil {
		return fmt.Errorf("session setup: %w", missingMIC)
	}
	encryptData := s.Flags&wire.SessionFlagEncryptData != 0 && n.Dialect.Is3()
	if err := c.startEncryption(s, encryptData, sessionKey[:], key, preauth); err != nil {
		return err
	}
	c.setSigner(s.ID, sg)
	s.SigningAlgorithm = int(n.SigningAlgorithm)
	return nil
}

// unsignedSession accepts s as a session without keys (guest or
// anonymous), unless the server or the configuration needs encryption or
// signing, which such a session cannot do.
func (c *Conn) unsignedSession(s *Session) error {
	switch {
	case s.Flags&wire.SessionFlagEncryptData != 0 && c.Negotiated().Dialect.Is3():
		// No key, so nothing to encrypt with.
		return fmt.Errorf("session setup: %w", ErrEncryptionRequired)
	case c.cfg.Encryption == EncryptOn:
		return ErrEncryptionUnavailable
	case c.cfg.RequireSigning:
		return ErrSigningUnavailable
	}
	c.log.Warn(context.Background(), "smb session is unsigned", slog.Bool("guest", s.IsGuest()), slog.Bool("anonymous", s.IsAnonymous()))
	return nil
}

// startEncryption derives the session's encryption keys when the
// connection can encrypt (section 3.2.5.3.1), and encrypts everything when
// the server or the configuration asks for it.
func (c *Conn) startEncryption(s *Session, encryptData bool, sessionKey, fullKey []byte, preauth *smbcrypto.PreauthHash) error {
	n := c.Negotiated()
	if !n.Dialect.Is3() || !n.SupportsEncryption() {
		switch {
		case encryptData:
			return fmt.Errorf("session setup: %w", ErrEncryptionRequired)
		case c.cfg.Encryption == EncryptOn:
			return ErrEncryptionUnavailable
		}
		return nil
	}
	enc, dec := smbcrypto.EncryptionKeys(n.Dialect, n.Cipher, sessionKey, fullKey, preauth)
	cr, err := smbcrypto.NewCrypter(n.Cipher, s.ID, enc, dec)
	if err != nil {
		return err
	}
	s.Encrypted = encryptData || c.cfg.Encryption != EncryptOff
	s.Cipher = n.Cipher
	c.setCrypto(s.ID, cr, s.Encrypted)
	return nil
}

// Logoff ends the session (MS-SMB2 section 2.2.7).
func (s *Session) Logoff(ctx context.Context) error {
	resp, _, err := s.conn.roundTrip(ctx, &Request{Command: wire.CmdLogoff, SessionID: s.ID, Body: wire.AppendEmpty4})
	s.conn.dropSigner(s.ID)
	s.conn.dropCrypto(s.ID)
	if err != nil {
		return err
	}
	return decodeOr(wire.DecodeEmpty4(resp.Msg))
}

// Echo sends an ECHO request on the session (MS-SMB2 section 2.2.28) and
// waits for the answer. It is the keepalive: it fails when the connection
// is dead and returns a [*StatusError] when the server has dropped or
// expired the session.
func (s *Session) Echo(ctx context.Context) error {
	resp, _, err := s.conn.roundTrip(ctx, &Request{Command: wire.CmdEcho, SessionID: s.ID, Body: wire.AppendEmpty4})
	if err != nil {
		return err
	}
	return decodeOr(wire.DecodeEmpty4(resp.Msg))
}

func (s *Session) logoffQuietly() {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	_ = s.Logoff(ctx)
}

// decodeOr wraps a decode error as a protocol violation.
func decodeOr(err error) error {
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	return nil
}
