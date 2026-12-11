package nfs

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/BeatGlow/fs/nfs/internal/proto"
)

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
		err = &Error{Op: se.Op, Path: se.Name, Version: se.Version, Status: se.Status, text: se.Text}
	}
	return &fs.PathError{Op: op, Path: path, Err: err}
}
