package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
)

// maxRangeDiscard is how many leading bytes of a 200 response a [RangeReader]
// reads and drops when the server ignores Range. Beyond it the read fails
// with [ErrRangeUnsupported] instead of downloading the file prefix.
const maxRangeDiscard = 1 << 20

// maxShortReplies is how many 206 replies in a row ReadAtContext accepts
// that return fewer bytes than asked for. A server that answers one byte per
// request would otherwise turn one large read into a request per byte.
const maxShortReplies = 8

// Validator identifies the version of a resource.
type Validator struct {
	// ETag is the entity-tag as [ParseETag] returns it, with quotes and
	// without the W/ prefix. Empty: not known.
	ETag string

	// LastModified is the Last-Modified date, used when ETag is empty or
	// weak. Zero: not known.
	LastModified time.Time

	// Weak reports that ETag is a weak validator. A weak ETag is compared
	// but not sent in If-Range.
	Weak bool
}

// RangeReader implements ReadAt over GET requests with a Range header
// (RFC 9110 §14). It is safe for concurrent use.
//
// Each request carries If-Range with the validator. A 206 response must have a
// Content-Range that matches the request and a validator that has not changed.
// A 200 response means either that the resource changed (a different validator
// or length: ErrChanged) or that the server ignores Range, in which case up to
// 1 MiB of prefix is skipped, and [ErrRangeUnsupported] is returned beyond
// that.
//
// A read whose 206 body is cut off part-way (an unexpected EOF, a connection
// error or [ErrStalled]) keeps the bytes it got and is retried once with a
// new request from where it stopped. This applies only when the request
// carries If-Range, so a retry cannot splice two versions of the resource
// together. The retry's own answer is checked as usual, and a 200 to it means
// the resource changed ([ErrChanged]). A second failure in a row ends the
// read with its error, and a retry that delivers its bytes gives the next
// failure of the same read a retry of its own. A cancelled or expired
// context, an error status, a transport error before a response and a server
// that ignores Range are never retried.
type RangeReader struct {
	c    *Client
	u    *url.URL
	size int64
	v    Validator
}

// NewRangeReader returns a [RangeReader] for u. size is the length of the
// resource in bytes, or -1 when unknown; with a known size, reads at or past
// it return [io.EOF] without a request.
func NewRangeReader(c *Client, u *url.URL, size int64, validator Validator) *RangeReader {
	uc := *u
	if validator.ETag != "" && !strings.HasPrefix(validator.ETag, `"`) {
		validator.ETag = `"` + validator.ETag + `"`
	}
	return &RangeReader{c: c, u: &uc, size: size, v: validator}
}

// ReadAt implements [io.ReaderAt] using [context.Background].
func (r *RangeReader) ReadAt(p []byte, off int64) (int, error) {
	return r.ReadAtContext(context.Background(), p, off)
}

// ReadAtContext reads len(p) bytes at offset off. It returns [io.EOF] when the
// read reaches the end of the resource, together with the bytes read.
func (r *RangeReader) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("httpx: negative offset")
	}
	total, short := 0, 0
	retrying := false // the next fetch is the retry of a cut body
	for len(p) > 0 {
		if r.size >= 0 && off >= r.size {
			return total, io.EOF
		}
		want := len(p)
		if r.size >= 0 && int64(want) > r.size-off {
			want = int(r.size - off)
		}
		n, err := r.fetch(ctx, p[:want], off, retrying)
		total += n
		p = p[n:]
		off += int64(n)
		var ce *cutError
		if errors.As(err, &ce) {
			err = ce.err
			if !retrying && r.retryable(ctx, err) {
				if r.c.log.Enabled(ctx, slog.LevelDebug) {
					r.c.log.Debug(ctx, "httpx: range retry", slog.String(logx.KeyURL, logx.URL(r.u)), slog.Int64("offset", off), slog.String(logx.KeyErr, err.Error()))
				}
				retrying = true
				continue
			}
		}
		if err != nil {
			if ce != nil {
				r.c.observeCut(ctx, err)
			}
			return total, err
		}
		retrying = false
		if n < want {
			if short++; short > maxShortReplies {
				return total, fmt.Errorf("%w: more than %d short replies in a row (last %d of %d bytes)", ErrBadRange, maxShortReplies, n, want)
			}
		} else {
			short = 0
		}
	}
	return total, nil
}

// cutError marks the error of a 206 body that failed after its headers
// arrived. ReadAtContext unwraps it before returning.
type cutError struct{ err error }

func (e *cutError) Error() string { return e.err.Error() }
func (e *cutError) Unwrap() error { return e.err }

// ifRange returns the If-Range value of a request, or "" when the reader has
// no validator to send.
func (r *RangeReader) ifRange() string {
	switch {
	case r.v.ETag != "" && !r.v.Weak:
		return r.v.ETag
	case !r.v.LastModified.IsZero():
		return r.v.LastModified.UTC().Format(http.TimeFormat)
	}
	return ""
}

// retryable reports whether a read cut off with err may be retried: the
// request was guarded by If-Range and the failure is not the caller's own
// context ending. The stall timer ends a body by cancelling its request, so
// [ErrStalled] is checked before context.Canceled.
func (r *RangeReader) retryable(ctx context.Context, err error) bool {
	if ctx != nil && ctx.Err() != nil || r.ifRange() == "" {
		return false
	}
	if errors.Is(err, ErrStalled) {
		return true
	}
	return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// fetch performs one request and returns n > 0 bytes or an error. A body that
// fails after the headers is returned as a *cutError. With retry set, the
// previous answer was a 206, so a 200 means the resource changed.
func (r *RangeReader) fetch(ctx context.Context, p []byte, off int64, retry bool) (int, error) {
	if off > math.MaxInt64-int64(len(p)) {
		return 0, errors.New("httpx: offset out of range")
	}
	// Client.Do copies the URL and sets its own context, so the request is
	// built directly instead of formatting and parsing the URL again.
	hdr := make(http.Header, 3)
	var rng [48]byte
	b := append(rng[:0], "bytes="...)
	b = strconv.AppendInt(b, off, 10)
	b = append(b, '-')
	b = strconv.AppendInt(b, off+int64(len(p))-1, 10)
	vals := [3]string{string(b), "identity", ""}
	hdr["Range"] = vals[0:1:1]
	hdr["Accept-Encoding"] = vals[1:2:2]
	if vals[2] = r.ifRange(); vals[2] != "" {
		hdr["If-Range"] = vals[2:3:3]
	}
	req := &http.Request{Method: http.MethodGet, URL: r.u, Header: hdr, Host: r.u.Host}
	resp, err := r.c.Do(ctx, req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusPartialContent:
		return r.read206(resp, p, off)
	case http.StatusOK:
		if retry {
			return 0, fmt.Errorf("%w: %s answered 200 to a retry", ErrChanged, logx.URL(r.u))
		}
		return r.read200(resp, p, off)
	case http.StatusRequestedRangeNotSatisfiable:
		return 0, r.read416(resp, off)
	case http.StatusPreconditionFailed:
		return 0, fmt.Errorf("%w: %s", ErrChanged, logx.URL(r.u))
	}
	return 0, StatusError(resp)
}

// checkValidator compares the validators of resp with the expected ones.
func (r *RangeReader) checkValidator(h http.Header) error {
	if r.v.ETag != "" {
		if tag, _, ok := ParseETag(h.Get("ETag")); ok && tag != r.v.ETag {
			return fmt.Errorf("%w: ETag is now %s", ErrChanged, tag)
		}
		return nil
	}
	if !r.v.LastModified.IsZero() {
		if lm, err := ParseHTTPDate(h.Get("Last-Modified")); err == nil &&
			!lm.Truncate(time.Second).Equal(r.v.LastModified.UTC().Truncate(time.Second)) {
			return fmt.Errorf("%w: Last-Modified is now %s", ErrChanged, lm.Format(http.TimeFormat))
		}
	}
	return nil
}

func (r *RangeReader) read206(resp *http.Response, p []byte, off int64) (int, error) {
	first, last, total, err := ParseContentRange(resp.Header.Get("Content-Range"))
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrBadRange, err)
	}
	// Some servers, MiniDLNA among them, answer with a larger range that
	// contains off. Accept one that starts at most maxRangeDiscard bytes
	// before off, skip up to off and read what p holds.
	if first > off || last < off || off-first > maxRangeDiscard {
		return 0, fmt.Errorf("%w: asked for %d-%d, got %d-%d", ErrBadRange, off, off+int64(len(p))-1, first, last)
	}
	n := min(last-off+1, int64(len(p)))
	if err := r.checkValidator(resp.Header); err != nil {
		return 0, err
	}
	if r.size >= 0 && total >= 0 && total != r.size {
		return 0, fmt.Errorf("%w: length is now %d, was %d", ErrChanged, total, r.size)
	}
	if skip := off - first; skip > 0 {
		if _, err := io.CopyN(io.Discard, resp.Body, skip); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, &cutError{err}
		}
	}
	got, err := io.ReadFull(resp.Body, p[:n])
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return got, &cutError{err}
	}
	if total >= 0 && off+n >= total && int(n) < len(p) {
		return got, io.EOF
	}
	return got, nil
}

func (r *RangeReader) read200(resp *http.Response, p []byte, off int64) (int, error) {
	if err := r.checkValidator(resp.Header); err != nil {
		return 0, err
	}
	if r.size >= 0 && resp.ContentLength >= 0 && resp.ContentLength != r.size {
		return 0, fmt.Errorf("%w: length is now %d, was %d", ErrChanged, resp.ContentLength, r.size)
	}
	if off > maxRangeDiscard {
		return 0, fmt.Errorf("%w: offset %d", ErrRangeUnsupported, off)
	}
	if _, err := io.CopyN(io.Discard, resp.Body, off); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		return 0, err
	}
	got, err := io.ReadFull(resp.Body, p)
	switch {
	case err == nil:
		return got, nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		if r.size >= 0 && off+int64(got) < r.size {
			return got, io.ErrUnexpectedEOF
		}
		return got, io.EOF
	}
	return got, err
}

func (r *RangeReader) read416(resp *http.Response, off int64) error {
	_, _, total, err := ParseContentRange(resp.Header.Get("Content-Range"))
	if err == nil && total >= 0 {
		if r.size >= 0 && total != r.size {
			return fmt.Errorf("%w: length is now %d, was %d", ErrChanged, total, r.size)
		}
		if off >= total {
			return io.EOF
		}
		return fmt.Errorf("%w: server rejected offset %d of %d", ErrBadRange, off, total)
	}
	if r.size < 0 {
		return io.EOF
	}
	return fmt.Errorf("%w: server rejected offset %d of %d", ErrChanged, off, r.size)
}
