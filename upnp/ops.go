package upnp

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
)

var (
	errIsDir  = errors.New("is a directory")
	errNotDir = errors.New("not a directory")
)

// check validates name for op.
func check(op, name string) error {
	if !gofs.ValidPath(name) {
		return &gofs.PathError{Op: op, Path: name, Err: gofs.ErrInvalid}
	}
	return nil
}

// Open opens the named file or directory.
func (f *FS) Open(name string) (gofs.File, error) {
	return f.OpenContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// OpenContext opens the named file or directory. Resolving the path lists
// each parent container (cached); an item whose size the listing did not
// give gets one HEAD request. Content is fetched by the first read.
//
// A regular file takes one of the Options.MaxOpenFiles slots until it is
// closed; OpenContext waits for a free slot until ctx ends, and fails with
// an error matching [io/fs.ErrClosed] if the file system closes meanwhile.
// A directory holds none.
func (f *FS) OpenContext(ctx context.Context, name string) (fs.File, error) {
	if err := check("open", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.resolve(ctx, name)
	if err != nil {
		return nil, f.c.pathError("open", name, err)
	}
	info = f.c.statItem(ctx, info)
	if !info.IsDir() {
		if err := f.c.slots.Acquire(ctx, f.c.ctx.Done()); err != nil {
			return nil, f.c.pathError("open", name, err)
		}
	}
	file := f.newFile(name, info)
	file.slot = !info.IsDir()
	return file, nil
}

// Stat returns file info for the named file or directory.
func (f *FS) Stat(name string) (gofs.FileInfo, error) {
	return f.StatContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatContext is like [FS.Stat] and honours ctx. For an item whose size the
// listing did not give, it sends one HEAD request (or a one-byte GET when
// the server rejects HEAD).
func (f *FS) StatContext(ctx context.Context, name string) (fs.FileInfo, error) {
	if err := check("stat", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.resolve(ctx, name)
	if err != nil {
		return nil, f.c.pathError("stat", name, err)
	}
	return f.c.statItem(ctx, info), nil
}

// StatTyped is like [FS.Stat] and also reports the type of the file system,
// "upnp".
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

// ReadDir reads the named directory.
func (f *FS) ReadDir(name string) ([]gofs.DirEntry, error) {
	return f.ReadDirContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadDirContext is like [FS.ReadDir] and honours ctx. It lists the whole
// container (Browse, paged) and returns the entries sorted by name. Entry
// Info makes no request; it reports a size of 0 for items whose size the
// server did not list.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if err := check("readdir", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "readdir", name)
	if err != nil {
		return nil, err
	}
	defer done()
	ents, err := f.entries(ctx, name)
	if err != nil {
		return nil, f.c.pathError("readdir", name, err)
	}
	out := make([]fs.DirEntry, len(ents))
	for i, e := range ents {
		out[i] = dirEntry{e}
	}
	return out, nil
}

// entries returns the sorted children of the directory name.
func (f *FS) entries(ctx context.Context, name string) ([]*fileInfo, error) {
	info, err := f.resolve(ctx, name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %w", gofs.ErrInvalid, errNotDir)
	}
	l, err := f.c.list(ctx, info.obj.ID)
	if err != nil {
		return nil, err
	}
	return l.entries, nil
}

// ReadFile reads the named file.
func (f *FS) ReadFile(name string) ([]byte, error) {
	return f.ReadFileContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadFileContext reads the whole file with one GET. It fails with an error
// matching [github.com/BeatGlow/fs.ErrFileTooLarge] when the file is larger
// than Options.MaxReadFile, and with one matching
// [github.com/BeatGlow/fs.ErrChanged] when the server sends a different
// number of bytes than the listing gave.
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := check("readfile", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.resolve(ctx, name)
	if err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	if info.IsDir() {
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errIsDir}
	}
	b, err := f.c.readAll(ctx, info)
	if err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	return b, nil
}

// readAll downloads an item's resource.
func (c *core) readAll(ctx context.Context, info *fileInfo) ([]byte, error) {
	if info.resURL == nil {
		return nil, info.resErr
	}
	limit := c.opts.MaxReadFile
	if info.size > limit {
		return nil, fmt.Errorf("upnp: %w: file is %d bytes, Options.MaxReadFile is %d", fs.ErrFileTooLarge, info.size, limit)
	}
	known := info.size >= 0
	if known && info.size < limit {
		// One byte more than listed is enough to see the body is longer.
		limit = info.size + 1
	}
	body, err := c.openBody(ctx, info.resURL, 0, info.size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	b, err := io.ReadAll(httpx.LimitBody(body, limit))
	switch {
	case errors.Is(err, httpx.ErrTooLarge) && known:
		return nil, fmt.Errorf("upnp: %w: the server listed %d bytes and sent more", fs.ErrChanged, info.size)
	case errors.Is(err, httpx.ErrTooLarge):
		return nil, fmt.Errorf("upnp: %w: file is longer than %d bytes, Options.MaxReadFile", fs.ErrFileTooLarge, limit)
	case err != nil:
		return nil, err
	case known && int64(len(b)) != info.size:
		return nil, fmt.Errorf("upnp: %w: read %d bytes, the server listed %d", fs.ErrChanged, len(b), info.size)
	}
	return b, nil
}

// Sub returns a view of the file system rooted at dir, which must be a
// container. The view shares the connection and cache with f; closing it
// does nothing, so close f instead. The returned value is an [*FS].
func (f *FS) Sub(dir string) (gofs.FS, error) {
	if err := check("sub", dir); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(nil, "sub", dir) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	defer done()
	info, err := f.resolve(ctx, dir)
	if err != nil {
		return nil, f.c.pathError("sub", dir, err)
	}
	if !info.IsDir() {
		return nil, &gofs.PathError{Op: "sub", Path: dir, Err: errNotDir}
	}
	return &FS{c: f.c, rootID: info.obj.ID, sub: true}, nil
}
