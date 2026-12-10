package smb

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"sync"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/client"
)

// File is an open file or directory on an SMB share. It implements
// [pfs.File], [io.ReaderAt], [io.Seeker] and [io/fs.ReadDirFile]. Reads at
// an offset (ReadAt) are safe for concurrent use; Read, Seek and ReadDir
// share the file offset and listing position and must not be used
// concurrently.
type File struct {
	c    *core
	name string
	h    *client.Handle
	info *fileInfo

	mu      sync.Mutex
	off     int64
	closed  bool
	listed  bool
	pending []pfs.DirEntry
}

var (
	_ pfs.File       = (*File)(nil)
	_ io.ReaderAt    = (*File)(nil)
	_ io.Seeker      = (*File)(nil)
	_ fs.ReadDirFile = (*File)(nil)
)

// PreferredReadSize returns the size of one READ request: reads of this
// size, or multiples of it, need the fewest round trips.
func (f *File) PreferredReadSize() int { return f.c.cl.ReadChunk() }

// Stat returns the file's info as of Open.
func (f *File) Stat() (fs.FileInfo, error) {
	if err := f.check("stat"); err != nil {
		return nil, err
	}
	return f.info, nil
}

func (f *File) check(op string) error {
	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	if closed || f.c.closed.Load() {
		return &fs.PathError{Op: op, Path: f.name, Err: fs.ErrClosed}
	}
	return nil
}

// Read reads up to len(p) bytes at the file offset.
func (f *File) Read(p []byte) (int, error) { return f.ReadContext(nil, p) } //nolint:staticcheck // nil means no cancellation

// ReadContext is Read with a context.
func (f *File) ReadContext(ctx context.Context, p []byte) (int, error) {
	if f.info.IsDir() {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: errIsDir}
	}
	ctx, cancel, err := f.c.begin(ctx, "read", f.name)
	defer cancel()
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: fs.ErrClosed}
	}
	if len(p) == 0 {
		return 0, nil
	}
	// One READ at most, so a Read returns as soon as some data arrives.
	n, err := f.c.cl.ReadAt(ctx, f.h, p[:min(len(p), f.c.cl.ReadChunk())], f.off)
	f.off += int64(n)
	if errors.Is(err, io.EOF) {
		if n > 0 {
			return n, nil
		}
		return 0, io.EOF
	}
	if err != nil {
		return n, f.c.pathError("read", f.name, err)
	}
	return n, nil
}

// ReadAt reads len(p) bytes at off, like [io.ReaderAt].
func (f *File) ReadAt(p []byte, off int64) (int, error) {
	return f.ReadAtContext(nil, p, off) //nolint:staticcheck // nil means no cancellation
}

// ReadAtContext is ReadAt with a context.
func (f *File) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if f.info.IsDir() {
		return 0, &fs.PathError{Op: "readat", Path: f.name, Err: fs.ErrInvalid}
	}
	if off < 0 {
		return 0, &fs.PathError{Op: "readat", Path: f.name, Err: fs.ErrInvalid}
	}
	ctx, cancel, err := f.c.begin(ctx, "readat", f.name)
	defer cancel()
	if err != nil {
		return 0, err
	}
	if err := f.check("readat"); err != nil {
		return 0, err
	}
	n, err := f.c.cl.ReadAt(ctx, f.h, p, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, f.c.pathError("readat", f.name, err)
	}
	return n, err
}

// Seek sets the offset for the next Read, like [io.Seeker]. Seeking
// relative to the end uses the size as of Open.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(nil, offset, whence) //nolint:staticcheck // nil means no cancellation
}

// SeekContext is Seek with a context. It sends nothing to the server.
func (f *File) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if f.info.IsDir() {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	_, cancel, err := f.c.begin(ctx, "seek", f.name)
	cancel()
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrClosed}
	}
	var abs int64
	switch whence {
	case io.SeekStart:
		abs = offset
	case io.SeekCurrent:
		abs = f.off + offset
	case io.SeekEnd:
		abs = f.info.Size() + offset
	default:
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	if abs < 0 {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	f.off = abs
	return abs, nil
}

// ReadDir reads directory entries, like [io/fs.ReadDirFile].
func (f *File) ReadDir(n int) ([]fs.DirEntry, error) {
	return f.ReadDirContext(nil, n) //nolint:staticcheck // nil means no cancellation
}

// ReadDirContext is ReadDir with a context. Entries come in the server's
// order. The listing is fetched on the first call.
func (f *File) ReadDirContext(ctx context.Context, n int) ([]pfs.DirEntry, error) {
	if !f.info.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: fs.ErrInvalid}
	}
	ctx, cancel, err := f.c.begin(ctx, "readdir", f.name)
	defer cancel()
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: fs.ErrClosed}
	}
	if !f.listed {
		var all []pfs.DirEntry
		restart := true
		for {
			batch, err := f.c.cl.ReadDir(ctx, f.h, restart)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, f.c.pathError("readdir", f.name, err)
			}
			all = append(all, f.c.entries(batch)...)
			restart = false
		}
		f.pending, f.listed = all, true
	}
	if n <= 0 {
		out := f.pending
		f.pending = nil
		if out == nil {
			out = []pfs.DirEntry{}
		}
		return out, nil
	}
	if len(f.pending) == 0 {
		return nil, io.EOF
	}
	k := min(n, len(f.pending))
	out := f.pending[:k:k]
	f.pending = f.pending[k:]
	return out, nil
}

// Close closes the file. It is safe to call more than once; later calls
// return an error that matches [io/fs.ErrClosed].
func (f *File) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return &fs.PathError{Op: "close", Path: f.name, Err: fs.ErrClosed}
	}
	f.closed = true
	f.mu.Unlock()
	if f.c.closed.Load() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	if err := f.c.cl.Close(ctx, f.h); err != nil {
		return f.c.pathError("close", f.name, err)
	}
	return nil
}
