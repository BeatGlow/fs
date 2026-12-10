// Package httpx is the HTTP layer shared by the HTTP-family file systems
// (webdav, the directory-index package and, later, s3).
//
// It wraps net/http with the policy those file systems need: redirects that
// keep the method and body, retries with Retry-After, a limit on concurrent
// requests, a stall timer on response bodies, authentication (Basic, Digest
// and Bearer) and a ReaderAt over HTTP Range requests.
package httpx

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
)

var (
	// ErrTooLarge is returned by readers made with LimitBody when the
	// source holds more than the allowed number of bytes.
	ErrTooLarge = errors.New("httpx: response body too large")

	// ErrStalled is returned by a response body read when the body
	// delivered fewer than 64 KiB in Config.StallTimeout of read time.
	ErrStalled = errors.New("httpx: response body stalled")

	// ErrRedirect is returned when a redirect is refused: too many hops, an
	// https to http downgrade, a cross-origin target without
	// Config.AllowCrossOrigin, or a Location that is not a usable URL.
	ErrRedirect = errors.New("httpx: redirect refused")

	// ErrChanged reports that the resource changed since its validator was
	// taken.
	ErrChanged = fmt.Errorf("http: %w", fs.ErrChanged)

	// ErrBadRange reports a range response that does not match the request.
	ErrBadRange = errors.New("httpx: unexpected range response")

	// ErrRangeUnsupported reports that the server ignores Range requests and
	// the offset is too far into the body to skip.
	ErrRangeUnsupported = fmt.Errorf("httpx: server does not support range requests: %w", errors.ErrUnsupported)
)

// Error is a failed HTTP exchange identified by its status code.
type Error struct {
	// Method is the request method.
	Method string

	// URL is the request URL without userinfo, query and fragment.
	URL string

	// Status is the HTTP status code.
	Status int
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("%s %s: %d %s", e.Method, e.URL, e.Status, http.StatusText(e.Status))
}

// Is maps 404 and 410 to fs.ErrNotExist and 401 and 403 to fs.ErrPermission.
func (e *Error) Is(target error) bool {
	switch e.Status {
	case http.StatusNotFound, http.StatusGone:
		return target == fs.ErrNotExist
	case http.StatusUnauthorized, http.StatusForbidden:
		return target == fs.ErrPermission
	}
	return false
}

// StatusError returns an *Error describing resp. It does not read or close
// the body.
func StatusError(resp *http.Response) error {
	e := &Error{Status: resp.StatusCode}
	if resp.Request != nil {
		e.Method = resp.Request.Method
		if resp.Request.URL != nil {
			e.URL = logx.URL(resp.Request.URL)
		}
	}
	return e
}
