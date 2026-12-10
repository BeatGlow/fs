package session

import (
	"context"
	"errors"
	"fmt"

	"github.com/BeatGlow/fs/internal/spnego"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// maxSetupRounds bounds the SESSION_SETUP exchange; NTLM needs two.
const maxSetupRounds = 8

// ErrEncryptionRequired means the server requires encryption for the
// session or share, which this version of the client cannot do yet.
var ErrEncryptionRequired = errors.New("smb session: server requires encryption")

// Session is an authenticated SMB2 session on a connection.
type Session struct {
	conn *Conn

	// ID is the SessionId the server assigned.
	ID uint64

	// Flags are the SessionFlags of the final SESSION_SETUP response.
	Flags uint16
}

// IsGuest reports whether the server mapped the session to its guest
// account.
func (s *Session) IsGuest() bool { return s.Flags&wire.SessionFlagIsGuest != 0 }

// IsAnonymous reports whether the session is a null session.
func (s *Session) IsAnonymous() bool { return s.Flags&wire.SessionFlagIsNull != 0 }

// Conn returns the connection the session runs on.
func (s *Session) Conn() *Conn { return s.conn }

// SessionSetup authenticates a new session with mech, wrapped in SPNEGO
// (MS-SMB2 sections 3.2.4.2.3 and 3.2.5.3). A rejected login is returned
// as a *StatusError for SESSION_SETUP, for example STATUS_LOGON_FAILURE.
//
// Only sessions without a key (anonymous) are supported so far: signing
// and the 3.1.1 key derivation arrive with password logins.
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
	var sid uint64
	for range maxSetupRounds {
		req := &wire.SessionSetupRequest{SecurityMode: secMode, Token: tok}
		resp, _, err := c.roundTrip(ctx, &Request{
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
		r, err := wire.DecodeSessionSetupResponse(resp.Msg)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		var out []byte
		done := false
		if len(r.Token) > 0 {
			if out, done, err = ini.Step(r.Token); err != nil {
				return nil, fmt.Errorf("session setup: %w", err)
			}
		}
		if h.Status == wire.StatusMoreProcessingRequired {
			if len(out) == 0 {
				return nil, fmt.Errorf("%w: server wants more but SPNEGO has nothing to send", ErrProtocol)
			}
			tok = out
			continue
		}
		// STATUS_SUCCESS. The final token, if any, must have completed
		// SPNEGO; an empty one is accepted (MS-SMB2 section 3.2.5.3.1).
		if len(r.Token) > 0 && !done {
			return nil, fmt.Errorf("%w: SESSION_SETUP succeeded before SPNEGO completed", ErrProtocol)
		}
		s := &Session{conn: c, ID: sid, Flags: r.SessionFlags}
		if err := c.checkSession(s, mech); err != nil {
			s.logoffQuietly()
			return nil, err
		}
		return s, nil
	}
	return nil, fmt.Errorf("%w: SESSION_SETUP did not finish in %d rounds", ErrProtocol, maxSetupRounds)
}

// checkSession applies the client rules that decide whether a finished
// session is usable.
func (c *Conn) checkSession(s *Session, mech spnego.Mechanism) error {
	if s.Flags&wire.SessionFlagEncryptData != 0 && c.Negotiated().Dialect.Is3() {
		return fmt.Errorf("session setup: %w", ErrEncryptionRequired)
	}
	if !s.IsAnonymous() && !s.IsGuest() && len(mech.SessionKey()) > 0 {
		return errors.New("smb session: signed sessions are not supported yet")
	}
	return nil
}

// Logoff ends the session (MS-SMB2 section 2.2.7).
func (s *Session) Logoff(ctx context.Context) error {
	resp, _, err := s.conn.roundTrip(ctx, &Request{Command: wire.CmdLogoff, SessionID: s.ID, Body: wire.AppendEmpty4})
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
