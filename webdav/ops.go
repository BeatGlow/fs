package webdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net/http"
	"net/url"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
)

var (
	_ fs.FS            = (*FS)(nil)
	_ fs.StatFS        = (*FS)(nil)
	_ fs.ReadDirFS     = (*FS)(nil)
	_ fs.ReadFileFS    = (*FS)(nil)
	_ fs.File          = (*File)(nil)
	_ io.ReaderAt      = (*File)(nil)
	_ io.Seeker        = (*File)(nil)
	_ gofs.ReadDirFile = (*File)(nil)
	_ fs.IdentityInfo  = (*fileInfo)(nil)
	_ fs.TypedStatFS   = (*FS)(nil)
)

// Open opens the named file or directory.
func (f *FS) Open(name string) (gofs.File, error) {
	return f.OpenContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// OpenContext opens the named file. It sends one PROPFIND (type, size, ETag)
// and no content request. A regular file holds an open slot (see
// [Options.MaxOpenFiles]) until it is closed; Open waits for one until ctx
// ends.
func (f *FS) OpenContext(ctx context.Context, name string) (fs.File, error) {
	if err := check("open", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.stat(ctx, name)
	if err != nil {
		return nil, f.c.pathError("open", name, err)
	}
	file := f.newFile(name, info)
	if !file.info.dir {
		if err := f.c.slots.Acquire(ctx, f.c.ctx.Done()); err != nil {
			return nil, f.c.pathError("open", name, err)
		}
		file.slot = true
	}
	return file, nil
}

// Stat returns file info for the named file or directory.
func (f *FS) Stat(name string) (gofs.FileInfo, error) {
	return f.StatContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatContext is like [FS.Stat] and honours ctx. It sends a PROPFIND with Depth
// 0.
func (f *FS) StatContext(ctx context.Context, name string) (fs.FileInfo, error) {
	if err := check("stat", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.stat(ctx, name)
	if err != nil {
		return nil, f.c.pathError("stat", name, err)
	}
	return info, nil
}

// ReadDir reads the named directory.
func (f *FS) ReadDir(name string) ([]gofs.DirEntry, error) {
	return f.ReadDirContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadDirContext is like [FS.ReadDir] and honours ctx. It sends one PROPFIND
// with Depth 1. Each entry carries its attributes, so DirEntry.Info makes no
// request. The entries are sorted by name.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if err := check("readdir", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "readdir", name)
	if err != nil {
		return nil, err
	}
	defer done()
	ents, err := f.list(ctx, name)
	if err != nil {
		return nil, f.c.pathError("readdir", name, err)
	}
	out := make([]fs.DirEntry, len(ents))
	for i, e := range ents {
		out[i] = e
	}
	return out, nil
}

// ReadFile reads the named file.
func (f *FS) ReadFile(name string) ([]byte, error) {
	return f.ReadFileContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadFileContext reads the whole file with one GET. It fails with an error
// matching [io/fs.ErrInvalid] when the file is larger than
// Options.MaxReadFile.
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := check("readfile", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.stat(ctx, name)
	if err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	if info.dir {
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errIsDir}
	}
	b, err := f.c.readAll(ctx, f.urlFor(name, false), info)
	if err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	return b, nil
}

// readAll downloads the file at u with a GET without Range. The size from
// the properties (when known) and Options.MaxReadFile bound the body.
func (c *core) readAll(ctx context.Context, u *url.URL, info *fileInfo) ([]byte, error) {
	limit := c.opts.MaxReadFile
	if info.size >= 0 {
		if info.size > limit {
			return nil, fmt.Errorf("webdav: %w: file is %d bytes, Options.MaxReadFile is %d", fs.ErrFileTooLarge, info.size, limit)
		}
		limit = info.size
	}
	resp, err := c.do(ctx, http.MethodGet, u, http.Header{"Accept-Encoding": {"identity"}}, "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, httpx.StatusError(resp)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: reply is %d bytes, limit %d", gofs.ErrInvalid, resp.ContentLength, limit)
	}
	b, err := io.ReadAll(httpx.LimitBody(resp.Body, limit))
	switch {
	case errors.Is(err, httpx.ErrTooLarge):
		return nil, fmt.Errorf("%w: reply is longer than %d bytes", gofs.ErrInvalid, limit)
	case err != nil:
		return nil, err
	case info.size >= 0 && int64(len(b)) != info.size:
		return nil, fmt.Errorf("%w: read %d bytes, expected %d", httpx.ErrChanged, len(b), info.size)
	}
	return b, nil
}

// Sub returns a view of the file system rooted at dir, which must be a
// collection. The view shares the connection with f; closing it does
// nothing, so close f instead. The returned value is an [*FS].
func (f *FS) Sub(dir string) (gofs.FS, error) {
	if err := check("sub", dir); err != nil {
		return nil, err
	}
	if dir == "." {
		return &FS{c: f.c, prefix: f.prefix, sub: true}, nil
	}
	ctx, done, err := f.c.begin(nil, "sub", dir) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.stat(ctx, dir)
	if err != nil {
		return nil, f.c.pathError("sub", dir, err)
	}
	if !info.dir {
		return nil, &gofs.PathError{Op: "sub", Path: dir, Err: errNotDir}
	}
	return &FS{c: f.c, prefix: f.join(dir), sub: true}, nil
}

// StatTyped is like [FS.Stat] and also reports the type of the file system,
// "webdav".
func (f *FS) StatTyped(name string) (fs.TypedFileInfo, error) {
	return f.StatTypedContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatTypedContext is like [FS.StatTyped] and honours ctx.
func (f *FS) StatTypedContext(ctx context.Context, name string) (fs.TypedFileInfo, error) {
	fi, err := f.StatContext(ctx, name)
	if err != nil {
		return nil, err
	}
	return fs.WithFSType(fi, f.Type()), nil
}
