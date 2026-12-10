package smb

import (
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"math"
	"sync"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/client"
)

// File is an open file or directory on an SMB share. It implements
// [fs.File], [io.ReaderAt], [io.Seeker] and [io/fs.ReadDirFile]. Reads at
// an offset (ReadAt) are safe for concurrent use; Read, Seek and ReadDir
// share the file offset and listing position and must not be used
// concurrently.
type File struct {
	c    *core
	cl   *client.Client // nil for the host root
	name string
	h    *client.Handle
	info fs.TypedFileInfo
	root bool // the host root, whose entries are shares

	mu      sync.Mutex
	off     int64
	buf     []byte // read-ahead data, starting at file offset bufOff
	bufOff  int64
	closed  bool
	listed  bool
	pending []fs.DirEntry
}

var (
	_ fs.File          = (*File)(nil)
	_ io.ReaderAt      = (*File)(nil)
	_ io.Seeker        = (*File)(nil)
	_ gofs.ReadDirFile = (*File)(nil)
)

// PreferredReadSize is the read size that suits the server; package
// github.com/BeatGlow/fs uses it as the io.Copy buffer size. It spans a
// whole read-ahead window, or one READ when read-ahead is off.
func (f *File) PreferredReadSize() int {
	if f.c.readAhead > 0 {
		return int(min(f.c.readAhead, math.MaxInt32))
	}
	if f.cl == nil {
		return DefaultReadAhead
	}
	return f.cl.ReadChunk()
}

// Stat returns the file's info as of Open.
func (f *File) Stat() (gofs.FileInfo, error) {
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
		return &gofs.PathError{Op: op, Path: f.name, Err: gofs.ErrClosed}
	}
	return nil
}

// Read reads up to len(p) bytes at the file offset.
func (f *File) Read(p []byte) (int, error) { return f.ReadContext(nil, p) } //nolint:staticcheck // nil means no cancellation

// ReadContext is Read with a context.
func (f *File) ReadContext(ctx context.Context, p []byte) (int, error) {
	if f.info.IsDir() {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: errIsDir}
	}
	ctx, cancel, err := f.c.begin(ctx, "read", f.name)
	defer cancel()
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: gofs.ErrClosed}
	}
	if len(p) == 0 {
		return 0, nil
	}
	if f.off >= f.bufOff && f.off < f.bufOff+int64(len(f.buf)) {
		n := copy(p, f.buf[f.off-f.bufOff:])
		f.off += int64(n)
		return n, nil
	}
	window := f.c.readAhead
	if window <= 0 || int64(len(p)) >= window {
		// Large reads go straight into p, one pipelined ReadAt.
		n, err := f.cl.ReadAt(ctx, f.h, p, f.off)
		f.off += int64(n)
		return f.readResult(n, err)
	}
	// Fill the read-ahead buffer up to the size seen at Open; past it
	// one READ still goes out, in case the file grew.
	want := min(window, int64(f.cl.ReadChunk()))
	if left := f.info.Size() - f.off; left > 0 {
		want = min(window, left)
	}
	if int64(cap(f.buf)) < want {
		f.buf = make([]byte, want)
	}
	buf := f.buf[:want]
	n, err := f.cl.ReadAt(ctx, f.h, buf, f.off)
	f.buf, f.bufOff = buf[:n], f.off
	m := copy(p, f.buf)
	f.off += int64(m)
	if m > 0 {
		return m, nil
	}
	return f.readResult(0, err)
}

// readResult maps a ReadAt result to Read's: io.EOF only with no data.
func (f *File) readResult(n int, err error) (int, error) {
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
		return 0, &gofs.PathError{Op: "readat", Path: f.name, Err: gofs.ErrInvalid}
	}
	if off < 0 {
		return 0, &gofs.PathError{Op: "readat", Path: f.name, Err: gofs.ErrInvalid}
	}
	ctx, cancel, err := f.c.begin(ctx, "readat", f.name)
	defer cancel()
	if err != nil {
		return 0, err
	}
	if err := f.check("readat"); err != nil {
		return 0, err
	}
	n, err := f.cl.ReadAt(ctx, f.h, p, off)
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
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: gofs.ErrInvalid}
	}
	_, cancel, err := f.c.begin(ctx, "seek", f.name)
	cancel()
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: gofs.ErrClosed}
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
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: gofs.ErrInvalid}
	}
	if abs < 0 {
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: gofs.ErrInvalid}
	}
	f.off = abs
	return abs, nil
}

// ReadDir reads directory entries, like [io/fs.ReadDirFile].
func (f *File) ReadDir(n int) ([]gofs.DirEntry, error) {
	return f.ReadDirContext(nil, n) //nolint:staticcheck // nil means no cancellation
}

// ReadDirContext is ReadDir with a context. Entries come in the server's
// order. The listing is fetched on the first call.
func (f *File) ReadDirContext(ctx context.Context, n int) ([]fs.DirEntry, error) {
	if !f.info.IsDir() {
		return nil, &gofs.PathError{Op: "readdir", Path: f.name, Err: gofs.ErrInvalid}
	}
	ctx, cancel, err := f.c.begin(ctx, "readdir", f.name)
	defer cancel()
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, &gofs.PathError{Op: "readdir", Path: f.name, Err: gofs.ErrClosed}
	}
	if !f.listed && f.root {
		all, err := f.c.listShares(ctx)
		if err != nil {
			return nil, f.c.pathError("readdir", f.name, err)
		}
		f.pending, f.listed = all, true
	}
	if !f.listed {
		var all []fs.DirEntry
		restart := true
		for {
			batch, err := f.cl.ReadDir(ctx, f.h, restart)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, f.c.pathError("readdir", f.name, err)
			}
			all = append(all, entries(f.cl, batch)...)
			restart = false
		}
		f.pending, f.listed = all, true
	}
	if n <= 0 {
		out := f.pending
		f.pending = nil
		if out == nil {
			out = []fs.DirEntry{}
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

// Close closes the file. It sends CLOSE to the server without waiting for
// the answer. It is safe to call more than once; later calls return an
// error that matches [io/fs.ErrClosed].
func (f *File) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return &gofs.PathError{Op: "close", Path: f.name, Err: gofs.ErrClosed}
	}
	f.closed = true
	f.buf = nil
	f.mu.Unlock()
	if f.root {
		return nil
	}
	<-f.c.slots
	if f.c.closed.Load() {
		return nil
	}
	// The CLOSE goes out without waiting for the answer, so closing
	// costs no round trip (as for listings). Nothing the server says
	// about it could change what the caller does next.
	f.cl.CloseDetached(f.h)
	return nil
}
