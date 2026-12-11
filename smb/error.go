package smb

import (
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/errx"
	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

var (
	// ErrAuth matches failed logins: the server refused the session or
	// the share for the credentials given (or for an anonymous login). It
	// also matches [github.com/BeatGlow/fs.ErrAuth].
	ErrAuth = errx.New("smb: authentication failed", fs.ErrAuth)

	// ErrUnsigned reports that the server gave an anonymous, guest or
	// otherwise unsigned session and [Options].AllowUnsigned is not set.
	// Such a session cannot be told from one of a spoofed server, which
	// can serve tampered files. It wraps [ErrAuth]. Pass unsigned=true
	// (or [WithAllowUnsigned]) for a server that only offers guest access,
	// or credentials for one that signs.
	ErrUnsigned = fmt.Errorf("%w: the server offers only an unsigned (anonymous or guest) session; pass unsigned=true to accept one, or credentials", ErrAuth)

	// ErrReloginLimit reports that the FS sent the saved credentials to the
	// server as often as it may within a time window (after reconnects, or
	// after refused upgrades to a user login), and will not send them
	// again until the window has passed. It wraps [ErrAuth], but the
	// password was not judged wrong.
	ErrReloginLimit = fmt.Errorf("%w: too many reconnects or logins in a short time; try again later", ErrAuth)

	// ErrConnLost reports that the connection to the server was dropped
	// (a failed keepalive, repeated timeouts, a protocol error) and the
	// operation could not be repeated on a new one, for example because
	// reconnecting is disabled or its time ran out. The FS itself is
	// still open. When reconnecting is enabled the next operation dials
	// again; when it is disabled (a negative RetryTimeout) every later
	// operation fails with ErrConnLost, and the caller closes the FS and
	// opens a new one. It does not match [io/fs.ErrClosed], which is only
	// for an FS that was closed.
	ErrConnLost = errx.New("smb: connection lost", errx.ErrConnLost)

	// ErrProtocol matches errors caused by a server that breaks the
	// protocol.
	ErrProtocol = session.ErrProtocol

	// errEmptyPasswordNoEncrypt refuses a login with an empty password
	// under [EncryptOn]: anyone on the network can compute its keys.
	errEmptyPasswordNoEncrypt = fmt.Errorf("%w: a login with an empty password cannot be encrypted securely", session.ErrEncryptionUnavailable)

	errNoHost = errors.New("smb: URL has no host")
	errIsDir  = errors.New("is a directory")
	errNotDir = errors.New("not a directory")
	errTooBig = fmt.Errorf("smb: %w", fs.ErrFileTooLarge)

	// ErrChanged reports that a file changed on the server after it was
	// opened: when the connection was lost and the file opened again, its
	// file id, size or change times were no longer the ones Open saw. It
	// wraps [github.com/BeatGlow/fs.ErrChanged] and so matches
	// [io/fs.ErrInvalid].
	ErrChanged = fmt.Errorf("smb: %w", fs.ErrChanged)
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
	if wire.Status(e.Status) == wire.StatusPathNotCovered {
		return fmt.Sprintf("smb %s: %v (the path crosses a DFS link, which is not supported)", e.Op, wire.Status(e.Status))
	}
	return fmt.Sprintf("smb %s: %v", e.Op, wire.Status(e.Status))
}

// Is maps statuses to the [io/fs] errors: the not-found family to
// [io/fs.ErrNotExist], access and sharing violations to
// [io/fs.ErrPermission], logon failures to [ErrAuth] and
// [github.com/BeatGlow/fs.ErrAuth], invalid names to
// [io/fs.ErrInvalid], and DFS redirections and STATUS_NOT_SUPPORTED to
// [errors.ErrUnsupported]. [Dial] returns STATUS_NOT_SUPPORTED when the
// server shares no dialect with the client.
func (e *Error) Is(target error) bool {
	s := wire.Status(e.Status)
	switch target {
	case gofs.ErrNotExist:
		switch s {
		case wire.StatusObjectNameNotFound, wire.StatusObjectPathNotFound, wire.StatusNoSuchFile,
			wire.StatusNotFound, wire.StatusBadNetworkName, wire.StatusBadNetworkPath,
			wire.StatusDeletePending, wire.StatusFileDeleted, wire.StatusNotADirectory:
			return true
		}
	case gofs.ErrPermission:
		switch s {
		case wire.StatusAccessDenied, wire.StatusSharingViolation, wire.StatusNetworkAccessDenied, wire.StatusCannotDelete:
			return true
		}
	case gofs.ErrInvalid:
		return s == wire.StatusObjectNameInvalid || s == wire.StatusObjectPathSyntaxBad || s == wire.StatusFileIsADirectory
	case ErrAuth, fs.ErrAuth:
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
		// The FS being closed is handled by pathError; a connection that
		// was dropped is not a closed FS.
		return fmt.Errorf("%w: %w", ErrConnLost, err)
	case errors.Is(err, ErrConnLost):
		return err
	case transportDown(err):
		// The server closed the TCP connection or it broke: the reader
		// or a write failed and the pending calls got that cause.
		return fmt.Errorf("%w: %w", ErrConnLost, err)
	case errors.Is(err, ErrServerChanged):
		return err // already says what happened
	case errors.Is(err, client.ErrSymlinkEscapes), errors.Is(err, client.ErrSymlinkLoop), errors.Is(err, client.ErrBadSymlink),
		errors.Is(err, client.ErrTooManyEntries):
		return fmt.Errorf("%w: %w", err, gofs.ErrInvalid)
	case errors.As(err, &se):
		if se.Status == wire.StatusEndOfFile {
			return io.EOF
		}
		return &Error{Op: se.Command.String(), Status: uint32(se.Status)}
	}
	return err
}

// transportDown reports whether err says the transport failed: the peer
// closed the connection, a read or write on it failed, or it was closed
// locally. Context errors do not count, though they implement [net.Error].
func transportDown(err error) bool {
	var op *net.OpError
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) || errors.As(err, &op)
}

// pathError wraps err for op on name. Context errors and [io.EOF] pass
// through the conversion unchanged.
func (c *core) pathError(op, name string, err error) error {
	if err == nil {
		return nil
	}
	var pe *gofs.PathError
	if errors.As(err, &pe) {
		return err
	}
	if c.closed.Load() {
		err = gofs.ErrClosed
	} else {
		err = convert(err)
	}
	return &gofs.PathError{Op: op, Path: name, Err: err}
}
