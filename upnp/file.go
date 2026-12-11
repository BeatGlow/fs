package upnp

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
)

// preferredReadSize is the read size [File] suggests to [io.Copy].
const preferredReadSize = 256 << 10

// maxSkip is the longest prefix a stream discards when a server answers a
// ranged GET with the whole body (the same bound [httpx.RangeReader] uses).
const maxSkip = 1 << 20

var (
	_ fs.File          = (*File)(nil)
	_ io.ReaderAt      = (*File)(nil)
	_ io.Seeker        = (*File)(nil)
	_ gofs.ReadDirFile = (*File)(nil)
)

// File is an open item or container. An item implements [io/fs.File],
// [io.ReaderAt] and [io.Seeker]; a container implements [io/fs.ReadDirFile].
//
// Sequential Read calls share one GET response, so servers without range
// support can still be read from start to end. Seek, or a Read after one,
// starts a new GET with a Range header. ReadAt sends one ranged GET per call
// and is safe for concurrent use; it needs range support beyond the first
// MiB. Read, Seek and ReadDir on one File serialize.
type File struct {
	c    *core
	name string
	info *fileInfo
	rr   *httpx.RangeReader // items with a resource

	// life ends when the file or the file system closes. Close cancels it
	// before it takes mu, so it never waits for a call in flight.
	life context.Context //nolint:containedctx // the lifetime of the file, cancelled by Close
	end  context.CancelFunc

	slot   bool // holds one of the MaxOpenFiles slots until Close
	closed atomic.Bool
	mu     sync.Mutex
	pos    int64
	body   io.ReadCloser // open stream at bodyOff, or nil
	cancel context.CancelFunc
	bodyAt int64

	listed  bool
	listing []*fileInfo
	dirPos  int
}

func (f *FS) newFile(name string, info *fileInfo) *File {
	file := &File{c: f.c, name: name, info: info}
	file.life, file.end = context.WithCancel(f.c.ctx)
	if info.resURL != nil {
		file.rr = httpx.NewRangeReader(f.c.client, info.resURL, info.size, httpx.Validator{})
	}
	return file
}

// PreferredReadSize is the read size that suits the server; package
// [github.com/BeatGlow/fs] uses it as the [io.Copy] buffer size.
func (f *File) PreferredReadSize() int { return preferredReadSize }

// Stat returns the file info taken at Open.
func (f *File) Stat() (gofs.FileInfo, error) {
	if f.closed.Load() || f.c.closed.Load() {
		return nil, &gofs.PathError{Op: "stat", Path: f.name, Err: gofs.ErrClosed}
	}
	return f.info, nil
}

func (f *File) begin(ctx context.Context, op string) (context.Context, context.CancelFunc, error) {
	if f.closed.Load() {
		return nil, nil, &gofs.PathError{Op: op, Path: f.name, Err: gofs.ErrClosed}
	}
	ctx, done, err := f.c.begin(ctx, op, f.name)
	if err != nil {
		return nil, nil, err
	}
	// Close ends the call at once, wherever it waits.
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(f.life, cancel)
	return ctx, func() { stop(); cancel(); done() }, nil
}

// fail wraps err for the caller; [io.EOF] passes through unchanged.
func (f *File) fail(op string, err error) error {
	if err == nil || err == io.EOF { //nolint:errorlint // io.EOF is returned as is by contract
		return err
	}
	if f.closed.Load() {
		err = gofs.ErrClosed
	}
	return f.c.pathError(op, f.name, err)
}

// Read reads from the current offset.
func (f *File) Read(p []byte) (int, error) { return f.ReadContext(nil, p) } //nolint:staticcheck // nil means no cancellation

// ReadContext is like [File.Read] and honours ctx. If ctx ends during the read,
// the open response is dropped and the next [File.Read] starts a new one.
// When the listing gave a size, no byte past it is returned, even if the
// server sends more.
func (f *File) ReadContext(ctx context.Context, p []byte) (int, error) {
	if f.info.IsDir() {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: errIsDir}
	}
	ctx, done, err := f.begin(ctx, "read")
	if err != nil {
		return 0, err
	}
	defer done()
	if f.info.resURL == nil {
		return 0, f.fail("read", f.info.resErr)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if f.info.size >= 0 && f.pos >= f.info.size {
		return 0, io.EOF
	}
	if f.body == nil || f.bodyAt != f.pos {
		f.closeBody()
		bctx, cancel := context.WithCancel(f.life)
		body, err := f.c.openBody(bctx, f.info.resURL, f.pos, f.info.size)
		if err != nil {
			cancel()
			if errors.Is(err, io.EOF) {
				return 0, io.EOF
			}
			return 0, f.fail("read", err)
		}
		if f.info.size >= 0 {
			body = limitedBody{io.LimitReader(body, f.info.size-f.pos), body}
		}
		f.body, f.cancel, f.bodyAt = body, cancel, f.pos
	}
	// The body outlives this call, so it runs under the file's context;
	// ctx ending cancels it.
	cancelBody := f.cancel
	stop := context.AfterFunc(ctx, cancelBody)
	n, err := f.body.Read(p)
	interrupted := !stop()
	f.pos += int64(n)
	f.bodyAt += int64(n)
	switch {
	case interrupted:
		f.closeBody()
		if n > 0 {
			return n, nil
		}
		return 0, f.fail("read", ctx.Err())
	case err == nil:
		return n, nil
	case errors.Is(err, io.EOF):
		f.closeBody()
		if f.info.size >= 0 && f.pos < f.info.size {
			return n, f.fail("read", io.ErrUnexpectedEOF)
		}
		if n > 0 {
			return n, nil
		}
		return 0, io.EOF
	}
	f.closeBody()
	if n > 0 {
		return n, nil
	}
	return 0, f.fail("read", err)
}

// limitedBody reads at most the bytes the listing promised and closes the
// underlying response.
type limitedBody struct {
	io.Reader
	io.Closer
}

// closeBody drops the open stream. The caller holds f.mu.
func (f *File) closeBody() {
	if f.body != nil {
		f.cancel()
		_ = f.body.Close()
		f.body, f.cancel = nil, nil
	}
}

// openBody sends a GET for u starting at off and returns the body
// positioned at off. A 200 reply to a ranged request means the server
// ignores ranges: up to 1 MiB of prefix is discarded, more fails with an
// error matching [errors.ErrUnsupported]. A 416 reply is [io.EOF]. A 206
// reply whose Content-Range total differs from size, the length the listing
// gave (-1 if none), fails with [fs.ErrChanged].
func (c *core) openBody(ctx context.Context, u *url.URL, off, size int64) (io.ReadCloser, error) {
	hdr := http.Header{"Accept-Encoding": {"identity"}}
	if off > 0 {
		hdr.Set("Range", "bytes="+strconv.FormatInt(off, 10)+"-")
	}
	resp, err := c.client.Do(ctx, &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: hdr})
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if off == 0 {
			return resp.Body, nil
		}
		if off > maxSkip {
			drain(resp.Body)
			return nil, fmt.Errorf("%w: offset %d", httpx.ErrRangeUnsupported, off)
		}
		if _, err := io.CopyN(io.Discard, resp.Body, off); err != nil {
			_ = resp.Body.Close()
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			return nil, err
		}
		return resp.Body, nil
	case http.StatusPartialContent:
		first, _, total, err := httpx.ParseContentRange(resp.Header.Get("Content-Range"))
		if err != nil || first != off {
			drain(resp.Body)
			return nil, fmt.Errorf("%w: asked for offset %d, got Content-Range %q", httpx.ErrBadRange, off, resp.Header.Get("Content-Range"))
		}
		if total >= 0 && size >= 0 && total != size {
			drain(resp.Body)
			return nil, fmt.Errorf("upnp: %w: the server listed %d bytes, Content-Range says %d", fs.ErrChanged, size, total)
		}
		return resp.Body, nil
	case http.StatusRequestedRangeNotSatisfiable:
		drain(resp.Body)
		return nil, io.EOF
	}
	err = httpx.StatusError(resp)
	drain(resp.Body)
	return nil, err
}

// ReadAt reads len(p) bytes at offset off without changing the current
// offset. At the end of the file it returns the bytes read and [io.EOF].
func (f *File) ReadAt(p []byte, off int64) (int, error) { return f.ReadAtContext(nil, p, off) } //nolint:staticcheck // nil means no cancellation

// ReadAtContext is like [File.ReadAt] and honours ctx.
func (f *File) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if f.info.IsDir() {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: fmt.Errorf("%w: %w", gofs.ErrInvalid, errIsDir)}
	}
	ctx, done, err := f.begin(ctx, "read")
	if err != nil {
		return 0, err
	}
	defer done()
	if off < 0 {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: fmt.Errorf("%w: negative offset", gofs.ErrInvalid)}
	}
	if f.rr == nil {
		return 0, f.fail("read", f.info.resErr)
	}
	n, err := f.rr.ReadAtContext(ctx, p, off)
	return n, f.fail("read", err)
}

// Seek sets the offset for the next [File.Read]. [io.SeekEnd] is relative to
// the size; it fails when the size is unknown.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(nil, offset, whence) //nolint:staticcheck // nil means no cancellation
}

// SeekContext is like [File.Seek]. It sends no request.
func (f *File) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if f.info.IsDir() {
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: %w", gofs.ErrInvalid, errIsDir)}
	}
	_, done, err := f.begin(ctx, "seek")
	if err != nil {
		return 0, err
	}
	done()
	f.mu.Lock()
	defer f.mu.Unlock()
	var base int64
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		base = f.pos
	case io.SeekEnd:
		if f.info.size < 0 {
			return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: the size is unknown", gofs.ErrInvalid)}
		}
		base = f.info.size
	default:
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: whence %d", gofs.ErrInvalid, whence)}
	}
	if offset > 0 && base > math.MaxInt64-offset || base+offset < 0 {
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: offset out of range", gofs.ErrInvalid)}
	}
	f.pos = base + offset
	return f.pos, nil
}

// ReadDir reads directory entries like [io/fs.ReadDirFile].
func (f *File) ReadDir(n int) ([]gofs.DirEntry, error) { return f.ReadDirContext(nil, n) } //nolint:staticcheck // nil means no cancellation

// ReadDirContext reads directory entries like [io/fs.ReadDirFile]. The first
// call lists the whole container, because entry names depend on all
// siblings; later calls page through that listing.
func (f *File) ReadDirContext(ctx context.Context, n int) ([]gofs.DirEntry, error) {
	if !f.info.IsDir() {
		return nil, &gofs.PathError{Op: "readdir", Path: f.name, Err: fmt.Errorf("%w: %w", gofs.ErrInvalid, errNotDir)}
	}
	ctx, done, err := f.begin(ctx, "readdir")
	if err != nil {
		return nil, err
	}
	defer done()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.listed {
		l, err := f.c.list(ctx, f.info.obj.ID)
		if err != nil {
			return nil, f.fail("readdir", err)
		}
		f.listing, f.listed = l.entries, true
	}
	rest := f.listing[f.dirPos:]
	if n > 0 {
		if len(rest) == 0 {
			return nil, io.EOF
		}
		rest = rest[:min(n, len(rest))]
	}
	f.dirPos += len(rest)
	out := make([]gofs.DirEntry, len(rest))
	for i, e := range rest {
		out[i] = dirEntry{e}
	}
	return out, nil
}

// Close releases the file and cancels its open response and any call in
// flight, which then fails with an error matching [io/fs.ErrClosed]. Close does
// not wait for them. A second Close reports [io/fs.ErrClosed].
func (f *File) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		return &gofs.PathError{Op: "close", Path: f.name, Err: gofs.ErrClosed}
	}
	f.end() // before mu: a Read or ReadDir in flight ends and lets go of it
	f.mu.Lock()
	f.closeBody()
	f.listing = nil
	f.mu.Unlock()
	if f.slot {
		f.c.slots.Release() // once: the CompareAndSwap above admits one Close
	}
	return nil
}
