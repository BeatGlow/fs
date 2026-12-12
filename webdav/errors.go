package webdav

import (
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"net/http"
	"net/url"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
)

// ErrChanged reports that a file changed on the server after it was opened.
// It wraps [github.com/BeatGlow/fs.ErrChanged], which matches
// [io/fs.ErrInvalid].
var ErrChanged = fmt.Errorf("webdav: %w", fs.ErrChanged)

// Error is a failure reported by the server through an HTTP status. Every
// [FS] and [File] method wraps it in a [*io/fs.PathError].
type Error struct {
	// Op is the HTTP method of the failed request, for example "PROPFIND".
	Op string

	// Path is the request path with credentials removed.
	Path string

	// Status is the HTTP status code.
	Status int

	// Precondition names the DAV error condition the server gave in the
	// body of the reply, such as "propfind-finite-depth". Empty if none.
	Precondition string

	// Err is an underlying cause, if any.
	Err error
}

// Error implements error.
func (e *Error) Error() string {
	s := fmt.Sprintf("webdav %s %s: %d %s", e.Op, e.Path, e.Status, http.StatusText(e.Status))
	if e.Precondition != "" {
		s += " (" + e.Precondition + ")"
	}
	return s
}

// Unwrap returns Err, or the [io/fs] sentinel that matches the status:
// [io/fs.ErrNotExist] for 404 and 410, [io/fs.ErrPermission] for 401 and
// 403, [errors.ErrUnsupported] for 405 and 501. It returns nil for other
// statuses.
func (e *Error) Unwrap() error {
	if e.Err != nil {
		return e.Err
	}
	switch e.Status {
	case http.StatusNotFound, http.StatusGone:
		return gofs.ErrNotExist
	case http.StatusUnauthorized, http.StatusForbidden:
		return gofs.ErrPermission
	case http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return errors.ErrUnsupported
	}
	return nil
}

// Is reports a 401 without an underlying cause as
// [github.com/BeatGlow/fs.ErrAuth], next to the [io/fs.ErrPermission] that
// Unwrap gives it.
func (e *Error) Is(target error) bool {
	return target == fs.ErrAuth && e.Err == nil && e.Status == http.StatusUnauthorized
}

// changedError carries the detail of a validator mismatch and matches
// ErrChanged.
type changedError struct{ detail error }

func (e changedError) Error() string {
	return "webdav: file changed since it was opened (" + e.detail.Error() + ")"
}
func (e changedError) Unwrap() []error { return []error{ErrChanged, e.detail} }

// pathError converts err, from httpx or from this package, into the error
// returned to callers: a *fs.PathError with op in [io/fs] style ("stat",
// "read") around an [*Error] for server statuses.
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
	}
	var he *httpx.Error
	switch {
	case errors.As(err, &he):
		err = &Error{Op: he.Method, Path: redactedPath(he.URL), Status: he.Status}
	case errors.Is(err, httpx.ErrChanged):
		err = changedError{detail: err}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		// keep the context error visible to errors.Is
	}
	return &gofs.PathError{Op: op, Path: name, Err: err}
}

// redactedPath returns the path of a redacted URL string, or the string
// itself when it does not parse.
func redactedPath(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	return u.EscapedPath()
}
