package session

import (
	"context"
	"errors"
	"fmt"

	"github.com/BeatGlow/fs/smb/internal/wire"
)

var (
	// ErrClosed is returned for calls on a closed connection.
	ErrClosed = errors.New("smb session: connection closed")

	// ErrProtocol means the server sent something the specification does
	// not allow. The connection is closed when it is detected by the reader.
	ErrProtocol = errors.New("smb session: protocol violation")

	// ErrTimeout means a response did not arrive within
	// Config.CallTimeout. It matches [context.DeadlineExceeded].
	ErrTimeout = fmt.Errorf("smb session: no response in time: %w", context.DeadlineExceeded)

	// ErrUnsignedGuest means a login with a session key got an unsigned
	// final response that claims a guest or null session. Anyone on the
	// path can forge that answer, so a caller that asked for a user
	// session treats it as final. It is joined to whatever else made the
	// session unusable (encryption, signing), so those still match.
	ErrUnsignedGuest = errors.New("smb session: unsigned guest or null answer to a login with a key")

	// ErrNoCredits means a request needs more message ids at once than
	// the server has granted, and nothing in flight could bring more. A
	// smaller request may still fit.
	ErrNoCredits = errors.New("smb session: server granted too few credits")

	// errNotAllowed means the client was about to send a request outside
	// its read-only allow-list. It is a bug in this module, never a server
	// fault.
	errNotAllowed = errors.New("smb session: request not allowed")
)

// StatusError is an error response from the server.
type StatusError struct {
	Command wire.Command
	Status  wire.Status
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("smb: %v: %v", e.Command, e.Status)
}
