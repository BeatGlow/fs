package upnp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"mime"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
)

// maxAlbumArt bounds an album art body in bytes. Cover images are tens of
// kilobytes to a few megabytes, so the cap is a fixed 16 MiB and not
// Options.MaxReadFile (256 MiB by default, sized for media): a hostile server
// that streams art for ever costs at most this much memory per open file.
const maxAlbumArt = 16 << 20

// artTimeout bounds one album art download, so a server that trickles bytes
// just fast enough to pass the stall check cannot hold the call for hours.
const artTimeout = time.Minute

// artName is the name of the file [FS.OpenAlbumArt] returns. The server
// chooses the art URL, so no part of it becomes a name.
const artName = "albumart"

var errNoAlbumArt = fmt.Errorf("upnp: object has no album art: %w", gofs.ErrNotExist)

var (
	_ fs.File     = (*artFile)(nil)
	_ io.ReaderAt = (*artFile)(nil)
	_ io.Seeker   = (*artFile)(nil)
)

// OpenAlbumArt opens the album art (upnp:albumArtURI) of the item or
// container at name. The URL is subject to the same host policy as media
// URLs, and the request goes through the same transport, timeouts and
// connection limits as a media read. Like a regular file from Open, the
// art holds one of the Options.MaxOpenFiles slots until it is closed, and
// OpenAlbumArt waits for a free one until ctx ends. The whole image is read into memory
// before OpenAlbumArt returns, at most 16 MiB and within one minute, so the
// returned file never touches the network again. It implements [io.ReaderAt]
// and [io.Seeker].
//
// The FileInfo from Stat reports the size of the image, and its Sys method
// returns an [*Item]: the metadata of the object, with Size, MIME and URL
// describing the art. MIME is the Content-Type the server sent, or "" when
// it sent none or an unreadable one. The name is "albumart".
//
// An object without art fails with an error matching [io/fs.ErrNotExist],
// and so does a server that answers 404. A URL that the host policy refuses
// fails with an error matching [ErrHostPolicy]. An image over 16 MiB fails
// with an error matching [github.com/BeatGlow/fs.ErrFileTooLarge]. All are
// wrapped in a [*io/fs.PathError].
func (f *FS) OpenAlbumArt(ctx context.Context, name string) (fs.File, error) {
	const op = "openalbumart"
	if err := check(op, name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, op, name)
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.resolve(ctx, name)
	if err != nil {
		return nil, f.c.pathError(op, name, err)
	}
	if info.obj.AlbumArtURI == "" {
		return nil, f.c.pathError(op, name, errNoAlbumArt)
	}
	u, err := f.c.resolveRef(info.obj.AlbumArtURI)
	if err != nil {
		return nil, f.c.pathError(op, name, err)
	}
	if err := f.c.slots.Acquire(ctx, f.c.ctx.Done()); err != nil {
		return nil, f.c.pathError(op, name, err)
	}
	art, err := f.c.fetchArt(ctx, info, u)
	if err != nil {
		f.c.slots.Release()
		return nil, f.c.pathError(op, name, err)
	}
	return &artFile{c: f.c, name: name, info: art, r: bytes.NewReader(art.data)}, nil
}

// artInfo is the [io/fs.FileInfo] of album art.
type artInfo struct {
	base *fileInfo // the object, made to describe the art
	mod  time.Time
	data []byte
}

func (a *artInfo) Name() string        { return artName }
func (a *artInfo) Size() int64         { return int64(len(a.data)) }
func (a *artInfo) Mode() gofs.FileMode { return 0o444 }
func (a *artInfo) ModTime() time.Time  { return a.mod }
func (a *artInfo) IsDir() bool         { return false }
func (a *artInfo) Sys() any            { return a.base.Sys() }
func (a *artInfo) String() string      { return fs.FormatFileInfo(a) }

// fetchArt downloads the album art of info from u, the resolved URL the host
// policy allowed. It sends a plain GET without Range: art is small, so a
// server that ignores or mishandles Range cannot matter.
func (c *core) fetchArt(ctx context.Context, info *fileInfo, u *url.URL) (*artInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, artTimeout)
	defer cancel()
	hdr := http.Header{"Accept-Encoding": {"identity"}}
	resp, err := c.client.Do(ctx, &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: hdr})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		err := httpx.StatusError(resp)
		drain(resp.Body)
		return nil, err
	}
	if resp.ContentLength > maxAlbumArt {
		return nil, fmt.Errorf("upnp: %w: album art is %d bytes, the limit is %d", fs.ErrFileTooLarge, resp.ContentLength, maxAlbumArt)
	}
	data, err := io.ReadAll(httpx.LimitBody(resp.Body, maxAlbumArt))
	switch {
	case errors.Is(err, httpx.ErrTooLarge):
		return nil, fmt.Errorf("upnp: %w: album art is longer than %d bytes", fs.ErrFileTooLarge, maxAlbumArt)
	case err != nil:
		return nil, err
	}
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")) // "" when absent or unreadable
	mod, _ := http.ParseTime(resp.Header.Get("Last-Modified"))        // zero when absent or unreadable
	base := *info
	o := *info.obj
	o.Container = false
	base.obj, base.res, base.resURL, base.resErr = &o, -1, u, nil
	base.size, base.mime = int64(len(data)), typ
	return &artInfo{base: &base, mod: mod, data: data}, nil
}

// artFile is an open album art image held in memory.
type artFile struct {
	c      *core // owns the open-file slot the file holds until Close
	name   string
	info   *artInfo
	closed atomic.Bool
	mu     sync.Mutex // guards the offset of r
	r      *bytes.Reader
}

// begin checks that the file is open and ctx has not ended.
func (a *artFile) begin(ctx context.Context, op string) error {
	if a.closed.Load() {
		return &gofs.PathError{Op: op, Path: a.name, Err: gofs.ErrClosed}
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return &gofs.PathError{Op: op, Path: a.name, Err: err}
		}
	}
	return nil
}

// Stat returns the file info taken at open.
func (a *artFile) Stat() (gofs.FileInfo, error) {
	if err := a.begin(context.TODO(), "stat"); err != nil {
		return nil, err
	}
	return a.info, nil
}

// Read reads from the current offset.
func (a *artFile) Read(p []byte) (int, error) { return a.ReadContext(nil, p) } //nolint:staticcheck // nil means no cancellation

// ReadContext is like [artFile.Read]. The data is in memory, so ctx is only
// checked before the read.
func (a *artFile) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := a.begin(ctx, "read"); err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.r.Read(p)
}

// ReadAt reads at off without changing the current offset.
func (a *artFile) ReadAt(p []byte, off int64) (int, error) { return a.ReadAtContext(nil, p, off) } //nolint:staticcheck // nil means no cancellation

// ReadAtContext is like [artFile.ReadAt].
func (a *artFile) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if err := a.begin(ctx, "read"); err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, &gofs.PathError{Op: "read", Path: a.name, Err: fmt.Errorf("%w: negative offset", gofs.ErrInvalid)}
	}
	return a.r.ReadAt(p, off)
}

// Seek sets the offset for the next Read.
func (a *artFile) Seek(offset int64, whence int) (int64, error) {
	return a.SeekContext(nil, offset, whence) //nolint:staticcheck // nil means no cancellation
}

// SeekContext is like [artFile.Seek].
func (a *artFile) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if err := a.begin(ctx, "seek"); err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	n, err := a.r.Seek(offset, whence)
	if err != nil {
		// A negative position or an unknown whence: the only errors of a Reader.
		return 0, &gofs.PathError{Op: "seek", Path: a.name, Err: fmt.Errorf("%w: bad offset or whence", gofs.ErrInvalid)}
	}
	return n, nil
}

// ReadDirContext fails: album art is a regular file.
func (a *artFile) ReadDirContext(ctx context.Context, _ int) ([]gofs.DirEntry, error) {
	if err := a.begin(ctx, "readdir"); err != nil {
		return nil, err
	}
	return nil, &gofs.PathError{Op: "readdir", Path: a.name, Err: fmt.Errorf("%w: %w", gofs.ErrInvalid, errNotDir)}
}

// Close releases the file. A second Close reports [io/fs.ErrClosed].
func (a *artFile) Close() error {
	if !a.closed.CompareAndSwap(false, true) {
		return &gofs.PathError{Op: "close", Path: a.name, Err: gofs.ErrClosed}
	}
	a.c.slots.Release()
	return nil
}
