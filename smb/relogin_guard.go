package smb

import (
	"context"
	"errors"
	"fmt"

	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/smb/internal/session"
)

// ErrServerChanged reports a reconnect to a server whose identity (its
// GUID or dialect) differs from the one the FS first connected to, where
// an anonymous login was refused. The client does not send the saved
// credentials to such a server: it may be another machine that took over
// the name or address. Open the FS again to log in afresh.
var ErrServerChanged = errors.New("smb: the server changed since the first connection")

// reloginChanged logs in on conn after a reconnect to a server that is
// not the one the FS first reached: anonymously only, whatever was
// accepted before, so that a spoofed server gets no NTLM response. A
// refusal matches ErrServerChanged.
func (l *login) reloginChanged(ctx context.Context, conn *session.Conn, share string) (*session.Session, *session.Tree, error) {
	s, t, err := l.try(ctx, conn, ntlm.NewAnonymous(l.o.ClientName), true, share)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: anonymous login refused: %w", ErrServerChanged, l.final(err, share, true))
	}
	return s, t, nil
}
