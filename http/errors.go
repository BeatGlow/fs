package http

import (
	"errors"
	"fmt"
	nethttp "net/http"
	"net/url"

	pfs "personal/fs"
	"personal/fs/http/internal/index"
)

// Errors returned by the package, besides the io/fs errors.
var (
	// ErrChanged reports that the file changed on the server after it was
	// opened. Open it again to read the new version.
	ErrChanged = errors.New("http: file changed since it was opened")

	// ErrRangeUnsupported reports a server that ignores Range requests
	// and so cannot serve a read at a non-zero offset.
	ErrRangeUnsupported = errors.New("http: server does not support range requests")

	// ErrNotListing reports a response that is not a directory listing.
	ErrNotListing = index.ErrNotListing

	// ErrListingTooLarge reports a listing over Options.MaxListingBytes.
	ErrListingTooLarge = index.ErrTooLarge

	// ErrTooManyEntries reports a listing over Options.MaxEntries.
	ErrTooManyEntries = index.ErrTooManyEntries
)

// Error is an unexpected HTTP status.
type Error struct {
	// Method is the request method.
	Method string

	// URL is the request URL with any password removed.
	URL string

	// Status is the HTTP status code.
	Status int
}

func (e *Error) Error() string {
	return fmt.Sprintf("http: %s %s: %d %s", e.Method, e.URL, e.Status, nethttp.StatusText(e.Status))
}

// Is maps 404 and 410 to fs.ErrNotExist, and 401 and 403 to fs.ErrPermission.
func (e *Error) Is(target error) bool {
	switch target {
	case pfs.ErrNotExist:
		return e.Status == nethttp.StatusNotFound || e.Status == nethttp.StatusGone
	case pfs.ErrPermission:
		return e.Status == nethttp.StatusUnauthorized || e.Status == nethttp.StatusForbidden
	}
	return false
}

func statusError(resp *nethttp.Response) *Error {
	u := ""
	if resp.Request != nil && resp.Request.URL != nil {
		u = redact(resp.Request.URL)
	}
	m := ""
	if resp.Request != nil {
		m = resp.Request.Method
	}
	return &Error{Method: m, URL: u, Status: resp.StatusCode}
}

func redact(u *url.URL) string { return u.Redacted() }
