package http

import (
	"github.com/BeatGlow/fs/http/internal/index"
	"github.com/BeatGlow/fs/internal/httpx"
)

// Errors returned by the package, besides the [io/fs] errors.
var (
	// ErrChanged reports that the file changed on the server after it was
	// opened. Open it again to read the new version. It wraps
	// [github.com/BeatGlow/fs.ErrChanged], which matches [io/fs.ErrInvalid].
	ErrChanged = httpx.ErrChanged

	// ErrRangeUnsupported reports a server that ignores Range requests
	// and so cannot serve a read at a non-zero offset.
	ErrRangeUnsupported = httpx.ErrRangeUnsupported

	// ErrNotListing reports a response that is not a directory listing.
	ErrNotListing = index.ErrNotListing

	// ErrListingTooLarge reports a listing over Options.MaxListingBytes.
	ErrListingTooLarge = index.ErrTooLarge

	// ErrTooManyEntries reports a listing over Options.MaxEntries.
	ErrTooManyEntries = index.ErrTooManyEntries
)

// Error is an unexpected HTTP status. It is the type behind most failures
// from the server; [errors.Is] maps 404 and 410 to [fs.ErrNotExist], 403 to
// [fs.ErrPermission], and 401 to both [fs.ErrAuth] and [fs.ErrPermission].
type Error = httpx.Error
