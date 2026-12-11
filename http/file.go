package http

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
)

// file is an open regular file. ReadAt is safe for concurrent use. Read and
// Seek share one offset and are serialized.
type file struct {
	fsys *FS
	name string
	info *fileInfo
	rr   *httpx.RangeReader

	closed atomic.Bool

	mu   sync.Mutex // guards off and the read-ahead buffer
	off  int64
	buf  []byte // read-ahead data
	bufO int64  // offset of buf[0]
}

var (
	_ fs.File = (*file)(nil)
)

// Stat returns the info recorded when the file was opened.
func (f *file) Stat() (fs.FileInfo, error) {
	if f.closed.Load() {
		return nil, &fs.PathError{Op: "stat", Path: f.name, Err: fs.ErrClosed}
	}
	return f.info, nil
}

// Close releases the file. A second Close returns [fs.ErrClosed].
func (f *file) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		return &fs.PathError{Op: "close", Path: f.name, Err: fs.ErrClosed}
	}
	f.mu.Lock()
	f.buf = nil
	f.mu.Unlock()
	f.fsys.slots.Release()
	return nil
}

func (f *file) check(ctx context.Context, op string) error {
	if f.closed.Load() || f.fsys.closed.Load() {
		return &fs.PathError{Op: op, Path: f.name, Err: fs.ErrClosed}
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return &fs.PathError{Op: op, Path: f.name, Err: err}
		}
	}
	return nil
}

// ReadDir fails: a file has no entries.
func (f *file) ReadDir(n int) ([]fs.DirEntry, error) { return f.ReadDirContext(noCtx, n) }

// ReadDirContext fails with [fs.ErrInvalid].
func (f *file) ReadDirContext(ctx context.Context, _ int) ([]fs.DirEntry, error) {
	if err := f.check(ctx, "readdir"); err != nil {
		return nil, err
	}
	return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: fs.ErrInvalid}
}

// Read implements [io.Reader].
func (f *file) Read(p []byte) (int, error) { return f.ReadContext(noCtx, p) }

// ReadContext reads at the current offset. Reads are served from a
// read-ahead buffer of Options.ReadAheadBytes.
func (f *file) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := f.check(ctx, "read"); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	size := f.info.size
	if f.off >= size {
		return 0, io.EOF
	}
	ra := f.fsys.set.ReadAheadBytes
	if ra <= 0 || int64(len(p)) >= ra {
		n, err := f.readAt(ctx, p, f.off)
		f.off += int64(n)
		if n > 0 && errors.Is(err, io.EOF) {
			err = nil
		}
		return n, err
	}
	if f.off < f.bufO || f.off >= f.bufO+int64(len(f.buf)) {
		want := int(min(ra, size-f.off))
		// Reuse the previous buffer: reads copy out of it, nothing aliases it.
		buf := f.buf[:0]
		if cap(buf) < want {
			buf = make([]byte, want)
		}
		buf = buf[:want]
		n, err := f.readAt(ctx, buf, f.off)
		if n == 0 {
			return 0, err
		}
		f.buf, f.bufO = buf[:n], f.off
	}
	n := copy(p, f.buf[f.off-f.bufO:])
	f.off += int64(n)
	return n, nil
}

// ReadAt implements [io.ReaderAt].
func (f *file) ReadAt(p []byte, off int64) (int, error) { return f.ReadAtContext(noCtx, p, off) }

// ReadAtContext reads len(p) bytes at off with Range requests of at most
// Options.MaxRangeBytes each. It returns [io.EOF] when fewer bytes remain. It
// does not move the offset and may be called concurrently.
func (f *file) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if err := f.check(ctx, "read"); err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: fs.ErrInvalid}
	}
	return f.readAt(ctx, p, off)
}

func (f *file) readAt(ctx context.Context, p []byte, off int64) (int, error) {
	size, maxRange := f.info.size, f.fsys.set.MaxRangeBytes
	total := 0
	for len(p) > 0 {
		if off >= size {
			return total, io.EOF
		}
		piece := p
		if int64(len(piece)) > maxRange {
			piece = piece[:maxRange]
		}
		n, err := f.rr.ReadAtContext(bg(ctx), piece, off)
		total += n
		off += int64(n)
		p = p[n:]
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(p) == 0 {
					return total, nil
				}
				return total, io.EOF
			}
			return total, pathErr("read", f.name, err)
		}
	}
	return total, nil
}

// Seek implements [io.Seeker].
func (f *file) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(noCtx, offset, whence)
}

// SeekContext sets the offset for the next Read. Seeking past the end is
// allowed; the next Read returns [io.EOF]. It makes no request.
func (f *file) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if err := f.check(ctx, "seek"); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var base int64
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		base = f.off
	case io.SeekEnd:
		base = f.info.size
	default:
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	if (offset > 0 && base > 1<<62-offset) || base+offset < 0 {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	f.off = base + offset
	return f.off, nil
}

// PreferredReadSize is the read size that suits the network: the read-ahead
// size, or 256 KiB when read-ahead is off.
func (f *file) PreferredReadSize() int {
	if ra := f.fsys.set.ReadAheadBytes; ra > 0 && ra <= 1<<30 {
		return int(ra)
	}
	return DefaultReadAheadBytes
}

// dir is an open directory. The listing is fetched on the first ReadDir.
type dir struct {
	fsys *FS
	name string
	info *fileInfo

	closed atomic.Bool

	mu      sync.Mutex
	entries []fs.DirEntry
	loaded  bool
	pos     int
}

var _ fs.File = (*dir)(nil)

// Stat returns the directory's info.
func (d *dir) Stat() (fs.FileInfo, error) {
	if d.closed.Load() {
		return nil, &fs.PathError{Op: "stat", Path: d.name, Err: fs.ErrClosed}
	}
	return d.info, nil
}

// Close releases the directory. A second Close returns [fs.ErrClosed].
func (d *dir) Close() error {
	if !d.closed.CompareAndSwap(false, true) {
		return &fs.PathError{Op: "close", Path: d.name, Err: fs.ErrClosed}
	}
	d.mu.Lock()
	d.entries = nil
	d.mu.Unlock()
	return nil
}

func (d *dir) check(ctx context.Context, op string) error {
	if d.closed.Load() || d.fsys.closed.Load() {
		return &fs.PathError{Op: op, Path: d.name, Err: fs.ErrClosed}
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return &fs.PathError{Op: op, Path: d.name, Err: err}
		}
	}
	return nil
}

func (d *dir) invalid(ctx context.Context, op string) error {
	if err := d.check(ctx, op); err != nil {
		return err
	}
	return &fs.PathError{Op: op, Path: d.name, Err: fs.ErrInvalid}
}

// Read fails: a directory has no bytes.
func (d *dir) Read(p []byte) (int, error) { return d.ReadContext(noCtx, p) }

// ReadContext fails with [fs.ErrInvalid].
func (d *dir) ReadContext(ctx context.Context, _ []byte) (int, error) {
	return 0, d.invalid(ctx, "read")
}

// ReadAt fails: a directory has no bytes.
func (d *dir) ReadAt(p []byte, off int64) (int, error) { return d.ReadAtContext(noCtx, p, off) }

// ReadAtContext fails with [fs.ErrInvalid].
func (d *dir) ReadAtContext(ctx context.Context, _ []byte, _ int64) (int, error) {
	return 0, d.invalid(ctx, "read")
}

// Seek fails: a directory has no offset.
func (d *dir) Seek(offset int64, whence int) (int64, error) {
	return d.SeekContext(noCtx, offset, whence)
}

// SeekContext fails with [fs.ErrInvalid].
func (d *dir) SeekContext(ctx context.Context, _ int64, _ int) (int64, error) {
	return 0, d.invalid(ctx, "seek")
}

// ReadDir implements [fs.ReadDirFile].
func (d *dir) ReadDir(n int) ([]fs.DirEntry, error) { return d.ReadDirContext(noCtx, n) }

// ReadDirContext follows [fs.ReadDirFile]: with n <= 0 it returns all
// remaining entries and a nil error; with n > 0 it returns at most n and
// [io.EOF] once none are left.
func (d *dir) ReadDirContext(ctx context.Context, n int) ([]fs.DirEntry, error) {
	if err := d.check(ctx, "readdir"); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.loaded {
		es, err := d.fsys.listDir(ctx, d.name)
		if err != nil {
			return nil, pathErr("readdir", d.name, err)
		}
		d.entries, d.loaded = es, true
	}
	rest := d.entries[d.pos:]
	if n <= 0 {
		d.pos = len(d.entries)
		return append([]fs.DirEntry(nil), rest...), nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	if n > len(rest) {
		n = len(rest)
	}
	d.pos += n
	return append([]fs.DirEntry(nil), rest[:n]...), nil
}
