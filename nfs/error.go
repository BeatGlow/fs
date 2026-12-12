package nfs

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// ErrInsecurePort is wrapped by an error when the server refuses the step
// into an export with a permission status and [Options.PrivilegedPort] is
// off. The step is the walk to the export in [Dial], or, for a file system
// opened at a server's pseudo-root (export "/"), the first path call that
// crosses from the pseudo-root into an export. The error matches
// [io/fs.ErrPermission] and whatever the refusal matched before, such as the
// [*Error] in a [*io/fs.PathError].
//
// A server that requires a privileged source port answers this way, but so
// does one that restricts the export by client address, so the port is a
// likely cause and not a certain one. To check, retry with
// [WithPrivilegedPort] (URL parameter privilegedport). On Linux that needs
// root or CAP_NET_BIND_SERVICE; macOS lets any user bind such ports. A
// permission error from inside an export never wraps ErrInsecurePort.
var ErrInsecurePort = fmt.Errorf("nfs: permission denied entering the export; the server may require a privileged source port (privilegedport=true): %w", fs.ErrPermission)

// insecurePortError is a dial error that also matches [ErrInsecurePort].
// Its text is the original error with a hint added.
type insecurePortError struct{ err error }

func (e *insecurePortError) Error() string {
	return e.err.Error() + "; the server may require a privileged source port (privilegedport=true)"
}

func (e *insecurePortError) Unwrap() []error { return []error{e.err, ErrInsecurePort} }

// entryRefused reports whether err is a permission refusal at the step into
// the export that a missing privileged source port could have caused, and
// opts, the resolved options, leave that port off.
func entryRefused(opts *Options, err error) bool {
	var se *proto.StatusError
	return !opts.PrivilegedPort && errors.As(err, &se) && se.Entry && errors.Is(se, fs.ErrPermission)
}

// Error is a failure reported by the NFS server. It is wrapped in a
// [*io/fs.PathError] by every [FS] and [File] method.
type Error struct {
	Op      string // protocol operation, for example "LOOKUP"
	Path    string // path component the server rejected, if known
	Version string // protocol version, for example "4.0"
	Status  uint32 // protocol status code (nfsstat4 for NFSv4)

	text string
}

// Error implements error.
func (e *Error) Error() string {
	s := e.text
	if s == "" {
		s = fmt.Sprintf("status %d", e.Status)
	}
	msg := fmt.Sprintf("nfs %s %s: %s", e.Version, e.Op, s)
	if e.Path != "" {
		msg += fmt.Sprintf(" (%q)", e.Path)
	}
	return msg
}

// Unwrap returns the [io/fs] sentinel that matches the status: ErrNotExist,
// ErrPermission, ErrInvalid or ErrExist. It returns nil for other statuses.
func (e *Error) Unwrap() error {
	se := &proto.StatusError{Status: e.Status}
	for _, s := range []error{fs.ErrNotExist, fs.ErrPermission, fs.ErrInvalid, fs.ErrExist} {
		if se.Is(s) {
			return s
		}
	}
	return nil
}

// pathError converts err from the backend or the resolver into the error
// returned to callers.
func (c *core) pathError(op, path string, err error) error {
	if err == nil {
		return nil
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return err
	}
	if c.closed.Load() {
		err = fs.ErrClosed
	}
	var se *proto.StatusError
	if errors.As(err, &se) {
		refused := entryRefused(&c.opts, se)
		err = &Error{Op: se.Op, Path: se.Name, Version: se.Version, Status: se.Status, text: se.Text}
		if refused {
			err = &insecurePortError{err}
		}
	}
	return &fs.PathError{Op: op, Path: path, Err: err}
}
