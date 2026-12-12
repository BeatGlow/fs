package smb

import (
	"context"
	"fmt"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/errx"
	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/smb/internal/session"
)

// ErrServerChanged reports a reconnect that the client refuses because
// the server may not be the one the FS first reached: its GUID or dialect
// differ, or the login that was signed before is no longer. It is
// permanent: open the FS again to log in afresh.
//
// The guard has limits. The server GUID is not authenticated, and pinning
// the IP address does not stop ARP spoofing, so an attacker who copies the
// GUID looks like the same server. What the guard stops is the saved
// credentials going to a server that differs, and a signed FS being
// served anonymously after a reconnect: once any session of the FS was
// signed, every later one must be, and a changed server is refused
// before any login is sent. Only an FS that was always unsigned
// ([Options].AllowUnsigned) logs in anonymously to a changed server. It
// also matches [github.com/BeatGlow/fs.ErrServerChanged].
var ErrServerChanged = errx.New("smb: the server changed since the first connection", fs.ErrServerChanged)

// reloginChanged logs in on conn after a reconnect to a server that is
// not the one the FS first reached, for an FS that was never signed:
// anonymously only, so that a spoofed server gets no NTLM response. A
// refusal matches [ErrServerChanged].
func (l *login) reloginChanged(ctx context.Context, conn *session.Conn, share string) (*session.Session, *session.Tree, error) {
	s, t, err := l.try(ctx, conn, ntlm.NewAnonymous(l.o.ClientName), true, false, share)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: anonymous login refused: %w", ErrServerChanged, l.final(err, share, true))
	}
	return s, t, nil
}
