package upnp

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/upnp/internal/cds"
	"github.com/BeatGlow/fs/upnp/internal/soap"
	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

var (
	// ErrLimit reports a server reply that exceeds a limit of [Options]:
	// a response, a DIDL-Lite document or a container that is too large,
	// or XML nested too deeply. It matches [io/fs.ErrInvalid].
	ErrLimit = fmt.Errorf("upnp: limit exceeded: %w", fs.ErrInvalid)

	// ErrHostPolicy reports a URL from the server that points at another
	// host, or uses a scheme other than http and https, while
	// Options.AllowCrossHost is off. It matches [io/fs.ErrPermission].
	ErrHostPolicy = fmt.Errorf("upnp: URL refused by host policy: %w", fs.ErrPermission)

	// ErrNoResource reports an item with no resource that can be fetched
	// with HTTP GET. It matches [errors.ErrUnsupported].
	ErrNoResource = fmt.Errorf("upnp: item has no http-get resource: %w", errors.ErrUnsupported)

	// ErrPaging reports a server whose Browse pages repeat.
	ErrPaging = cds.ErrPaging
)

// Error is a UPnP error returned by a ContentDirectory action. Every [FS]
// and [File] method wraps it in a [*io/fs.PathError].
type Error struct {
	// Code is the UPnP errorCode, for example 701 (no such object) or 720
	// (cannot process the request).
	Code int

	// Description is the server's errorDescription, possibly empty.
	Description string
}

// Error implements error.
func (e *Error) Error() string {
	if e.Description == "" {
		return fmt.Sprintf("upnp: error %d", e.Code)
	}
	return fmt.Sprintf("upnp: error %d (%s)", e.Code, e.Description)
}

// Unwrap returns the [io/fs] sentinel that matches the code:
// [io/fs.ErrNotExist] for 701, [io/fs.ErrInvalid] for 402, 600 and 601,
// [errors.ErrUnsupported] for 401 and 602, and nil otherwise.
func (e *Error) Unwrap() error {
	switch e.Code {
	case cds.CodeNoSuchObject:
		return fs.ErrNotExist
	case cds.CodeInvalidArgs, cds.CodeArgumentInvalid, cds.CodeArgumentOutOfRange:
		return fs.ErrInvalid
	case cds.CodeInvalidAction, cds.CodeOptionalAction:
		return errors.ErrUnsupported
	}
	return nil
}

// wrapErr converts an internal error into the error returned to callers:
// UPnP faults become [*Error] and limit errors match [ErrLimit].
func wrapErr(err error) error {
	var f *soap.Fault
	switch {
	case err == nil:
		return nil
	case errors.As(err, &f):
		return &Error{Code: f.Code, Description: f.Description}
	case errors.Is(err, xmlx.ErrLimit), errors.Is(err, httpx.ErrTooLarge):
		if errors.Is(err, ErrLimit) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrLimit, err)
	}
	return err
}

// pathError wraps err in a [*io/fs.PathError] for op and name.
func (c *core) pathError(op, name string, err error) error {
	if err == nil {
		return nil
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return err
	}
	if c.closed.Load() && !errors.Is(err, context.DeadlineExceeded) {
		err = fs.ErrClosed
	}
	return &fs.PathError{Op: op, Path: name, Err: wrapErr(err)}
}
