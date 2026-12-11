package sftp

import (
	"errors"
	"fmt"
	gofs "io/fs"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/client"
	"github.com/BeatGlow/fs/sftp/internal/session"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// Status codes of the server's replies, as in the protocol draft, section 7.
const (
	CodeEOF              = uint32(wire.StatusEOF)
	CodeNoSuchFile       = uint32(wire.StatusNoSuchFile)
	CodePermissionDenied = uint32(wire.StatusPermissionDenied)
	CodeFailure          = uint32(wire.StatusFailure)
	CodeBadMessage       = uint32(wire.StatusBadMessage)
	CodeNoConnection     = uint32(wire.StatusNoConnection)
	CodeConnectionLost   = uint32(wire.StatusConnectionLost)
	CodeOpUnsupported    = uint32(wire.StatusOpUnsupported)
)

var (
	// ErrProtocol matches errors caused by a server that breaks the
	// protocol: a reply of the wrong type, data longer than asked for, an
	// oversized packet.
	ErrProtocol = client.ErrProtocol

	// ErrChanged reports that a file changed on the server (its size or
	// modification time) between Open and a read that needed a new server
	// handle after a reconnect. It is also returned when the path no longer
	// resolves to the same place or is no longer a regular file (or, for a
	// directory listing, a directory). It wraps
	// [github.com/BeatGlow/fs.ErrChanged], which matches [io/fs.ErrInvalid].
	ErrChanged = fmt.Errorf("sftp: %w", fs.ErrChanged)

	// ErrTooManyEntries means a directory has more entries than
	// [Options.MaxEntries]. It matches [io/fs.ErrInvalid].
	ErrTooManyEntries = fmt.Errorf("sftp: too many directory entries: %w", gofs.ErrInvalid)

	errIsDir  = errors.New("is a directory")
	errNotDir = fmt.Errorf("not a directory: %w", gofs.ErrNotExist)

	errEscape  = fmt.Errorf("symbolic link leaves the root: %w", gofs.ErrInvalid)
	errLoop    = fmt.Errorf("too many symbolic links: %w", gofs.ErrInvalid)
	errBadLink = fmt.Errorf("invalid symbolic link: %w", gofs.ErrInvalid)
	errIrreg   = fmt.Errorf("not a regular file: %w", gofs.ErrInvalid)
	errTooBig  = fmt.Errorf("sftp: %w", fs.ErrFileTooLarge)
)

// Error is a failure the server reported in a STATUS reply. Every [FS] and
// [File] method wraps it in a [*io/fs.PathError].
type Error struct {
	// Op names the request, such as "stat" or "opendir".
	Op string

	// Code is the status code; see the Code constants.
	Code uint32

	// Message is the text the server sent. It is not trusted.
	Message string
}

// Error implements error.
func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("sftp %s: %v", e.Op, wire.Status(e.Code))
	}
	return fmt.Sprintf("sftp %s: %v: %q", e.Op, wire.Status(e.Code), e.Message)
}

// Is makes the error match [io/fs.ErrNotExist] for NO_SUCH_FILE,
// [io/fs.ErrPermission] for PERMISSION_DENIED, and [io/fs.ErrInvalid] and
// [errors.ErrUnsupported] for OP_UNSUPPORTED.
func (e *Error) Is(target error) bool {
	switch target {
	case gofs.ErrNotExist:
		return e.Code == CodeNoSuchFile
	case gofs.ErrPermission:
		return e.Code == CodePermissionDenied
	case gofs.ErrInvalid, errors.ErrUnsupported:
		return e.Code == CodeOpUnsupported
	}
	return false
}

// pathError converts err, from the client, the session or this package, into
// the error returned to callers: a *fs.PathError around an [*Error] for server
// statuses.
func (c *core) pathError(op, name string, err error) error {
	if err == nil {
		return nil
	}
	var pe *gofs.PathError
	if errors.As(err, &pe) {
		return err
	}
	var se *client.StatusError
	switch {
	case c.closed.Load(), errors.Is(err, client.ErrClosed), errors.Is(err, session.ErrClosed):
		err = gofs.ErrClosed
	case errors.Is(err, client.ErrTooManyEntries):
		err = fmt.Errorf("%w (%w)", ErrTooManyEntries, err)
	case errors.As(err, &se):
		err = &Error{Op: se.Op, Code: uint32(se.Code), Message: se.Message}
	}
	return &gofs.PathError{Op: op, Path: name, Err: err}
}
