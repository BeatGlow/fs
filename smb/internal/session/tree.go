package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/BeatGlow/fs/smb/internal/wire"
)

// closeTimeout bounds best-effort cleanup requests sent without a caller
// context (LOGOFF after a refused session, detached CLOSE).
const closeTimeout = 5 * time.Second

// Tree is a connection to one share.
type Tree struct {
	sess *Session

	// ID is the TreeId the server assigned.
	ID uint32

	// share is the share name as connected.
	share string

	// Type is the share type, one of the wire.ShareType* values.
	Type uint8

	// Flags are the ShareFlags of the TREE_CONNECT response.
	Flags uint32

	// MaximalAccess is the access the server would grant on the share.
	MaximalAccess uint32

	// Encrypted is set when the share requires encryption, so every
	// request on the tree is encrypted.
	Encrypted bool
}

// Session returns the session the tree belongs to.
func (t *Tree) Session() *Session { return t.sess }

// TreeConnect connects to \\server\share (MS-SMB2 section 3.2.4.2.4). A
// share that does not exist gives a [*StatusError] with
// STATUS_BAD_NETWORK_NAME.
func (s *Session) TreeConnect(ctx context.Context, server, share string) (*Tree, error) {
	if server == "" || share == "" || strings.ContainsAny(server+share, `\/`) {
		return nil, fmt.Errorf("smb session: bad share path %q on %q", share, server)
	}
	path := `\\` + server + `\` + share
	resp, _, err := s.conn.roundTrip(ctx, &Request{
		Command:   wire.CmdTreeConnect,
		SessionID: s.ID,
		Body: func(b []byte, base int) ([]byte, error) {
			return wire.AppendTreeConnectRequest(b, base, path)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("tree connect %s: %w", share, err)
	}
	r, err := wire.DecodeTreeConnectResponse(resp.Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	t := &Tree{
		sess:          s,
		ID:            resp.Header.TreeID,
		share:         share,
		Type:          r.ShareType,
		Flags:         r.ShareFlags,
		MaximalAccess: r.MaximalAccess,
	}
	if r.ShareFlags&wire.ShareFlagEncryptData != 0 && s.conn.Negotiated().Dialect.Is3() {
		// Section 3.2.5.5: everything on this tree is encrypted from now
		// on; without keys the share cannot be used.
		if err := s.conn.encryptTree(s.ID, t.ID); err != nil {
			t.disconnectQuietly()
			return nil, fmt.Errorf("tree connect %s: %w", share, err)
		}
		t.Encrypted = true
	}
	if err := t.validateNegotiate(ctx); err != nil {
		t.disconnectQuietly()
		return nil, err
	}
	return t, nil
}

// ErrDowngrade means FSCTL_VALIDATE_NEGOTIATE_INFO found that the
// NEGOTIATE exchange was tampered with. The connection is closed.
var ErrDowngrade = errors.New("smb session: negotiation was tampered with")

// validateNegotiate runs FSCTL_VALIDATE_NEGOTIATE_INFO once per
// connection, on the first tree of a signed session, when the client
// offered a 3.x dialect and the server chose anything but 3.1.1 (MS-SMB2
// sections 3.2.4.2.4 and 3.2.5.14.12). 3.1.1 is protected by the
// pre-authentication hash instead; unsigned sessions cannot validate.
//
// Only a verified match, or a signed answer that is not STATUS_ACCESS_DENIED
// (a server without the FSCTL), counts as validated. Any other outcome,
// such as no answer before the call times out or ctx ends, closes the
// connection: it may be downgraded and the check must not be skipped by
// the next session. One validation runs at a time, and tree connects that
// arrive meanwhile wait for its verdict.
func (t *Tree) validateNegotiate(ctx context.Context) error {
	c := t.sess.conn
	n := c.Negotiated()
	offer := n.offer
	if !t.sess.Signed() || n.Dialect == wire.Dialect311 || offer == nil ||
		!offer.Dialects[len(offer.Dialects)-1].Is3() || c.validated.Load() {
		return nil
	}
	select {
	case c.valGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.Err()
	}
	defer func() { <-c.valGate }()
	if c.validated.Load() {
		return nil
	}
	in := wire.AppendValidateNegotiateRequest(nil, &wire.ValidateNegotiateInfo{
		Capabilities: offer.Capabilities,
		GUID:         offer.ClientGUID,
		SecurityMode: offer.SecurityMode,
		Dialects:     offer.Dialects,
	})
	req := t.Request(wire.CmdIoctl, func(b []byte, base int) ([]byte, error) {
		return wire.AppendIoctlRequest(b, base, &wire.IoctlRequest{
			CtlCode:           wire.FsctlValidateNegotiateInfo,
			FileID:            wire.RelatedFileID,
			Input:             in,
			MaxOutputResponse: wire.ValidateNegotiateResponseSize,
		})
	})
	// The response is verified like every response of a signed session,
	// so an unsigned or forged one has already failed the connection.
	resps, err := t.Compound(ctx, req)
	if err != nil {
		if c.Err() != nil {
			return fmt.Errorf("validate negotiate: %w", err)
		}
		// Without an answer the negotiation stays unchecked.
		return c.downgrade(fmt.Sprintf("no answer to FSCTL_VALIDATE_NEGOTIATE_INFO: %v", err))
	}
	h := resps[0].Header
	switch h.Status {
	case wire.StatusSuccess:
	case wire.StatusAccessDenied:
		return c.downgrade("server denied FSCTL_VALIDATE_NEGOTIATE_INFO")
	default:
		// A signed error answer (servers that do not implement the
		// FSCTL) cannot be forged, so it does not prove tampering.
		c.log.Debug(ctx, "smb validate negotiate not supported", slog.String("status", h.Status.String()))
		c.validated.Store(true)
		return nil
	}
	r, err := wire.DecodeIoctlResponse(resps[0].Msg)
	if err != nil {
		return c.downgrade(err.Error())
	}
	got, err := wire.ParseValidateNegotiateResponse(r.Output)
	if err != nil {
		return c.downgrade(err.Error())
	}
	want := &wire.ValidateNegotiateInfo{
		Capabilities: n.ServerCapabilities,
		GUID:         n.ServerGUID,
		SecurityMode: n.serverSecurityMode,
		Dialects:     []wire.Dialect{n.Dialect},
	}
	if !got.Equal(want) {
		return c.downgrade(fmt.Sprintf("server reports %+v, negotiated %+v", got, want))
	}
	c.validated.Store(true)
	return nil
}

// downgrade closes the connection after a failed validation.
func (c *Conn) downgrade(why string) error {
	err := fmt.Errorf("%w: %s", ErrDowngrade, why)
	_ = c.fail(err)
	return err
}

// Request returns a request on this tree.
func (t *Tree) Request(cmd wire.Command, body func(b []byte, base int) ([]byte, error)) *Request {
	return &Request{Command: cmd, SessionID: t.sess.ID, TreeID: t.ID, Body: body, pipe: t.isPipe()}
}

// Post sends reqs, which must be on this tree, as one related chain
// without waiting for the responses (see [Conn.Post]).
func (t *Tree) Post(ctx context.Context, reqs ...*Request) error {
	return t.sess.conn.Post(ctx, reqs...)
}

// Compound sends reqs, which must be on this tree, as one related chain.
func (t *Tree) Compound(ctx context.Context, reqs ...*Request) ([]*Response, error) {
	return t.sess.conn.Compound(ctx, reqs...)
}

// Disconnect ends the tree connect (MS-SMB2 section 2.2.11).
func (t *Tree) Disconnect(ctx context.Context) error {
	resp, _, err := t.sess.conn.roundTrip(ctx, t.Request(wire.CmdTreeDisconnect, wire.AppendEmpty4))
	if err != nil {
		return err
	}
	return decodeOr(wire.DecodeEmpty4(resp.Msg))
}

func (t *Tree) disconnectQuietly() {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	_ = t.Disconnect(ctx)
}

// isPipe reports whether the tree is the named pipe share. The share type
// comes from the server, so the name asked for must be IPC$ as well
// (MS-SMB2 section 3.3.5.7 lets only that share hold named pipes).
func (t *Tree) isPipe() bool {
	return t.Type == wire.ShareTypePipe && strings.EqualFold(t.share, "IPC$")
}
