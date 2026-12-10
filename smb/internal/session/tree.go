package session

import (
	"context"
	"fmt"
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

	// Share is the share name as connected.
	Share string

	// Type is the share type, one of the wire.ShareType* values.
	Type uint8

	// Flags are the ShareFlags of the TREE_CONNECT response.
	Flags uint32

	// MaximalAccess is the access the server would grant on the share.
	MaximalAccess uint32
}

// Session returns the session the tree belongs to.
func (t *Tree) Session() *Session { return t.sess }

// TreeConnect connects to \\server\share (MS-SMB2 section 3.2.4.2.4). A
// share that does not exist gives a *StatusError with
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
		Share:         share,
		Type:          r.ShareType,
		Flags:         r.ShareFlags,
		MaximalAccess: r.MaximalAccess,
	}
	if r.ShareFlags&wire.ShareFlagEncryptData != 0 && s.conn.Negotiated().Dialect.Is3() {
		t.disconnectQuietly()
		return nil, fmt.Errorf("tree connect %s: %w", share, ErrEncryptionRequired)
	}
	return t, nil
}

// Request returns a request on this tree.
func (t *Tree) Request(cmd wire.Command, body func(b []byte, base int) ([]byte, error)) *Request {
	return &Request{Command: cmd, SessionID: t.sess.ID, TreeID: t.ID, Body: body}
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
