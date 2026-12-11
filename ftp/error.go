package ftp

import (
	"errors"
	"fmt"
	gofs "io/fs"
	"strings"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/ftp/internal/data"
	"github.com/BeatGlow/fs/ftp/internal/list"
)

// Sentinel errors, matched with [errors.Is].
var (
	// ErrAuth means the server refused the login, or the credentials
	// provider gave up. It also matches [fs.ErrAuth].
	ErrAuth = ctrl.ErrAuth

	// ErrNoTLS means TLS was asked for and the server refused AUTH TLS,
	// PBSZ or PROT P.
	ErrNoTLS = ctrl.ErrNoTLS

	// ErrPlainLogin means a login would have gone over plain text: a
	// password login on a connection without TLS and without tls=none, or
	// any login while [Options.RequireTLS] was set. It is raised before
	// the credentials provider is asked and before USER is sent.
	ErrPlainLogin = errors.New("ftp: login without TLS refused")

	// ErrForeign means a PASV reply named an address other than the
	// server's and foreign addresses are not allowed.
	ErrForeign = data.ErrForeign

	// ErrTruncated means a transfer ended without the server confirming
	// it, or ended before the size that the server gave for the file in a
	// SIZE reply (or in an MLSD or MLST fact that SIZE then confirms),
	// even if it confirmed the end.
	ErrTruncated = data.ErrTruncated

	// ErrTLSReuse means a TLS handshake on a data connection failed, which
	// usually means the server insists on TLS session reuse; see
	// [Options.TLSMaxVersion].
	ErrTLSReuse = data.ErrReuse

	// ErrNoRestart means the server refused REST, so a read can't start
	// in the middle of a file. It matches [io/fs.ErrInvalid].
	ErrNoRestart = fmt.Errorf("ftp: server does not support REST: %w", gofs.ErrInvalid)

	// ErrTooMany means a listing exceeded [Options.MaxDirEntries] or
	// [Options.MaxListBytes]. It matches [io/fs.ErrInvalid].
	ErrTooMany = fmt.Errorf("ftp: directory listing too large: %w", gofs.ErrInvalid)

	errIsDir  = errors.New("is a directory")
	errNotDir = fmt.Errorf("not a directory: %w", gofs.ErrNotExist)

	errTooBig  = fmt.Errorf("ftp: %w", fs.ErrFileTooLarge)
	errBadName = fmt.Errorf("name contains CR, LF or NUL: %w", gofs.ErrInvalid)
)

// Error is a negative reply from the server. Every [FS] and [File] method
// wraps it in a [*io/fs.PathError].
type Error struct {
	// Op is the command that failed, such as "RETR" or "MLST".
	Op string

	// Code is the reply code, as in RFC 959 §4.2.
	Code int

	// Msg is the reply text. It comes from the server and is not trusted.
	Msg string
}

// Error implements error.
func (e *Error) Error() string { return fmt.Sprintf("ftp %s: %d %q", e.Op, e.Code, e.Msg) }

// Is maps reply codes to the [io/fs] errors. 550 is used by servers both for
// a missing file and for one the user may not read; it matches
// [io/fs.ErrPermission] when the text says so and [io/fs.ErrNotExist]
// otherwise. 530 (not logged in) matches [io/fs.ErrPermission] and
// [ErrAuth]; 500, 502 and 504 match [errors.ErrUnsupported].
func (e *Error) Is(target error) bool {
	switch target {
	case gofs.ErrNotExist:
		return (e.Code == 550 || e.Code == 450) && !permissionText(e.Msg)
	case gofs.ErrPermission:
		return e.Code == 530 || e.Code == 532 || (e.Code == 550 || e.Code == 450) && permissionText(e.Msg)
	case ErrAuth, fs.ErrAuth:
		return e.Code == 530
	case errors.ErrUnsupported:
		return e.Code == 500 || e.Code == 502 || e.Code == 504
	}
	return false
}

// permissionText reports whether a reply's text speaks of permissions.
func permissionText(msg string) bool {
	m := strings.ToLower(msg)
	for _, w := range []string{"permission", "access denied", "not allowed", "forbidden", "denied"} {
		if strings.Contains(m, w) {
			return true
		}
	}
	return false
}

// pathError converts err into the error returned to callers: a
// [*io/fs.PathError], with a server reply as an [*Error].
func (c *core) pathError(op, name string, err error) error {
	if err == nil {
		return nil
	}
	// Only a top-level *PathError is final. One wrapped in another error
	// (an I/O error from a custom dialer, say) still gets this op and name.
	if _, ok := err.(*gofs.PathError); ok { //nolint:errorlint // a wrapped *PathError must not pass
		return err
	}
	var re *ctrl.ReplyError
	switch {
	case c.closed.Load():
		err = gofs.ErrClosed
	case errors.Is(err, list.ErrTooMany):
		err = ErrTooMany
	case errors.As(err, &re) && !errors.Is(err, ErrNoTLS) && !errors.Is(err, ErrTruncated) && !errors.Is(err, ErrAuth):
		err = &Error{Op: re.Cmd, Code: re.Code, Msg: re.Msg}
	}
	return &gofs.PathError{Op: op, Path: name, Err: err}
}

// replyCode returns the code of a server reply in err, or 0.
func replyCode(err error) int {
	var re *ctrl.ReplyError
	if errors.As(err, &re) {
		return re.Code
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0
}

// retryable reports whether an idempotent operation may run again on a
// fresh connection after err.
func retryable(err error) bool {
	if errors.Is(err, ctrl.ErrBroken) || errors.Is(err, data.ErrDial) {
		return true
	}
	switch replyCode(err) {
	case 421, 425, 426, 450, 451:
		return true
	}
	return false
}

// unsupported reports whether err is a reply saying the command is not
// implemented.
func unsupported(err error) bool {
	if errors.Is(err, ctrl.ErrBroken) {
		return false // "500 OOPS:" is a crash, not a missing command
	}
	switch replyCode(err) {
	case 500, 502, 504:
		return true
	}
	return false
}

// isLimit reports whether a login failed because the server has too many
// connections.
func isLimit(err error) bool {
	var re *ctrl.ReplyError
	if !errors.As(err, &re) {
		return false
	}
	if re.Code == 421 {
		return true
	}
	if re.Code == 530 {
		m := strings.ToLower(re.Msg)
		return strings.Contains(m, "too many") || strings.Contains(m, "maximum") || strings.Contains(m, "limit")
	}
	return false
}
