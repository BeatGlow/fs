package client

import (
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/BeatGlow/fs/internal/errx"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

var (
	// ErrClosed is the cause recorded by [Client.Close].
	ErrClosed = errors.New("sftp client: closed")

	// ErrProtocol marks a server reply that breaks the protocol: an
	// unexpected packet type, an unknown request ID, data longer than
	// requested.
	ErrProtocol = errors.New("sftp client: protocol violation")

	// ErrVersion means the server speaks a protocol version other than 3.
	ErrVersion = errors.New("sftp client: unsupported protocol version")

	// ErrNoProgress means the server kept answering without advancing, with
	// empty DATA or empty NAME replies.
	ErrNoProgress = errors.New("sftp client: no progress")

	// ErrTooManyEntries means a directory has more entries than
	// [Config.MaxDirEntries].
	ErrTooManyEntries = errors.New("sftp client: too many directory entries")

	// ErrBadName means a directory entry name is empty or contains '/' or
	// NUL, which only a hostile or broken server sends.
	ErrBadName = errors.New("sftp client: invalid entry name")
)

// StatusError is a STATUS reply that reports failure.
type StatusError struct {
	// Op names the request, such as "stat".
	Op string

	// Code is the server's status code.
	Code wire.Status

	// Message is the server's text, which is not trusted.
	Message string
}

// Error implements error.
func (e *StatusError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("sftp %s: %v", e.Op, e.Code)
	}
	return fmt.Sprintf("sftp %s: %v: %s", e.Op, e.Code, e.Message)
}

// Is makes [errors.Is](err, [fs.ErrNotExist]), [fs.ErrPermission],
// [fs.ErrInvalid] (for OP_UNSUPPORTED) and [io.EOF] work on the matching codes.
// The codes NO_CONNECTION and CONNECTION_LOST also match the internal
// connection-lost marker, which [github.com/BeatGlow/fs.Classify] reports as
// unreachable.
func (e *StatusError) Is(target error) bool {
	switch target {
	case fs.ErrNotExist:
		return e.Code == wire.StatusNoSuchFile
	case fs.ErrPermission:
		return e.Code == wire.StatusPermissionDenied
	case fs.ErrInvalid:
		return e.Code == wire.StatusOpUnsupported
	case io.EOF:
		return e.Code == wire.StatusEOF
	case errx.ErrConnLost:
		return e.Retryable()
	}
	return false
}

// Retryable reports whether the code says the connection, not the request,
// is at fault.
func (e *StatusError) Retryable() bool {
	return e.Code == wire.StatusNoConnection || e.Code == wire.StatusConnectionLost
}
