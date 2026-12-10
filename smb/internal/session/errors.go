package session

import (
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
