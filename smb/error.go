package smb

import (
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

var (
	// ErrAuth matches failed logins: the server refused the session or
	// the share for the credentials given (or for an anonymous login).
	ErrAuth = errors.New("smb: authentication failed")

	// ErrProtocol matches errors caused by a server that breaks the
	// protocol.
	ErrProtocol = session.ErrProtocol

	errNoHost  = errors.New("smb: URL has no host")
	errNoShare = fmt.Errorf("smb: URL has no share (listing a server's shares is not supported yet): %w", errors.ErrUnsupported)
	errIsDir   = errors.New("is a directory")
	errNotDir  = errors.New("not a directory")
	errTooBig  = fmt.Errorf("file exceeds the ReadFile limit: %w", fs.ErrInvalid)
)

// Error is a failure the server reported as an NTSTATUS code. Every [FS]
// and [File] method wraps it in a [*io/fs.PathError].
type Error struct {
	// Op names the SMB command, such as "CREATE" or "READ".
	Op string

	// Status is the NTSTATUS value (MS-ERREF section 2.3).
	Status uint32
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("smb %s: %v", e.Op, wire.Status(e.Status))
}

// Is maps statuses to the io/fs errors: the not-found family to
// [io/fs.ErrNotExist], access and sharing violations to
// [io/fs.ErrPermission], logon failures to [ErrAuth], invalid names to
// [io/fs.ErrInvalid] and DFS redirections to [errors.ErrUnsupported].
func (e *Error) Is(target error) bool {
	s := wire.Status(e.Status)
	switch target {
	case fs.ErrNotExist:
		switch s {
		case wire.StatusObjectNameNotFound, wire.StatusObjectPathNotFound, wire.StatusNoSuchFile,
			wire.StatusNotFound, wire.StatusBadNetworkName, wire.StatusBadNetworkPath,
			wire.StatusDeletePending, wire.StatusFileDeleted, wire.StatusNotADirectory:
			return true
		}
	case fs.ErrPermission:
		switch s {
		case wire.StatusAccessDenied, wire.StatusSharingViolation, wire.StatusNetworkAccessDenied, wire.StatusCannotDelete:
			return true
		}
	case fs.ErrInvalid:
		return s == wire.StatusObjectNameInvalid || s == wire.StatusObjectPathSyntaxBad || s == wire.StatusFileIsADirectory
	case ErrAuth:
		return isAuthStatus(s)
	case errors.ErrUnsupported:
		return s == wire.StatusPathNotCovered || s == wire.StatusNotSupported
	}
	return false
}

func isAuthStatus(s wire.Status) bool {
	switch s {
	case wire.StatusLogonFailure, wire.StatusWrongPassword, wire.StatusNoSuchUser, wire.StatusAccountDisabled,
		wire.StatusAccountRestriction, wire.StatusAccountExpired, wire.StatusAccountLockedOut,
		wire.StatusPasswordExpired, wire.StatusPasswordMustChange, wire.StatusInvalidLogonHours,
		wire.StatusInvalidWorkstation:
		return true
	}
	return false
}

// convert turns an error from the internal packages into the error
// callers see inside the PathError.
func convert(err error) error {
	var se *session.StatusError
	switch {
	case errors.Is(err, session.ErrClosed):
		return fs.ErrClosed
	case errors.Is(err, client.ErrSymlinkEscapes), errors.Is(err, client.ErrSymlinkLoop):
		return fmt.Errorf("%w: %w", err, fs.ErrInvalid)
	case errors.As(err, &se):
		if se.Status == wire.StatusEndOfFile {
			return io.EOF
		}
		return &Error{Op: se.Command.String(), Status: uint32(se.Status)}
	}
	return err
}

// pathError wraps err for op on name. Context errors and io.EOF pass
// through the conversion unchanged.
func (c *core) pathError(op, name string, err error) error {
	if err == nil {
		return nil
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return err
	}
	if c.closed.Load() {
		err = fs.ErrClosed
	} else {
		err = convert(err)
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}
