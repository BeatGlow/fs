package webdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"sync"
	"sync/atomic"

	"github.com/BeatGlow/fs/internal/httpx"
)

var (
	errIsDir  = errors.New("is a directory")
	errNotDir = errors.New("not a directory")
)

// File is an open file or directory. A regular file implements [io/fs.File],
// [io.ReaderAt] and [io.Seeker]; a directory implements [io/fs.ReadDirFile].
// ReadAt is safe for concurrent use; Read, Seek and ReadDir on one File
// serialize.
//
// Open sends no content request. The first read issues a GET with a Range
// header, and each request carries If-Range with the validator seen at
// Open, so a file that changed in between fails with [ErrChanged].
type File struct {
	c    *core
	fsys *FS
	name string
	info *fileInfo
	rr   *httpx.RangeReader // regular files

	listed  bool       // directories: the listing was fetched
	listing []dirEntry // directories: all entries, sorted
	dirPos  int

	closed atomic.Bool
	slot   bool       // holds an open-file slot, freed by the first Close
	mu     sync.Mutex // guards pos, buf, bufOff
	pos    int64
	buf    []byte // read-ahead data starting at bufOff
	bufOff int64
}

// newFile returns a [File] for name, a file or directory described by info.
func (f *FS) newFile(name string, info *fileInfo) *File {
	file := &File{c: f.c, fsys: f, name: name, info: info}
	if info.dir {
		return file
	}
	v := httpx.Validator{LastModified: info.mod}
	if tag, weak, ok := httpx.ParseETag(info.attr.ETag); ok {
		v.ETag, v.Weak = tag, weak
	}
	file.rr = httpx.NewRangeReader(f.c.client, f.urlFor(name, false), info.size, v)
	return file
}

// PreferredReadSize is the read size that suits the server; package
// [github.com/BeatGlow/fs] uses it as the [io.Copy] buffer size.
func (f *File) PreferredReadSize() int {
	ra := f.c.opts.ReadAheadBytes
	if ra <= 0 {
		ra = DefaultReadAheadBytes
	}
	return int(min(ra, f.c.opts.MaxRangeBytes, math.MaxInt32))
}

// Stat returns the file info taken at Open.
func (f *File) Stat() (fs.FileInfo, error) {
	if f.closed.Load() || f.c.closed.Load() {
		return nil, &fs.PathError{Op: "stat", Path: f.name, Err: fs.ErrClosed}
	}
	return f.info, nil
}

// Read reads from the current offset. It fetches ReadAheadBytes at a time and
// serves small reads from that buffer.
func (f *File) Read(p []byte) (int, error) { return f.ReadContext(nil, p) } //nolint:staticcheck // nil means no cancellation

// ReadContext is like [File.Read] and honours ctx.
func (f *File) ReadContext(ctx context.Context, p []byte) (int, error) {
	if f.info.dir {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: errIsDir}
	}
	if n, ok := f.readBuffered(ctx, p); ok {
		return n, nil
	}
	ctx, done, err := f.begin(ctx, "read")
	if err != nil {
		return 0, err
	}
	defer done()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if f.info.size >= 0 && f.pos >= f.info.size {
		return 0, io.EOF
	}
	if f.pos >= f.bufOff && f.pos < f.bufOff+int64(len(f.buf)) {
		n := copy(p, f.buf[f.pos-f.bufOff:])
		f.pos += int64(n)
		return n, nil
	}
	if f.c.opts.ReadAheadBytes < 0 || int64(len(p)) >= f.c.opts.ReadAheadBytes {
		n, err := f.readAt(ctx, p, f.pos)
		f.pos += int64(n)
		if errors.Is(err, io.EOF) && n > 0 {
			err = nil
		}
		return n, f.fail("read", err)
	}
	want := f.c.opts.ReadAheadBytes
	if f.info.size >= 0 {
		want = min(want, f.info.size-f.pos)
	}
	if int64(cap(f.buf)) < want {
		f.buf = make([]byte, want)
	}
	buf := f.buf[:want]
	n, err := f.readAt(ctx, buf, f.pos)
	f.buf, f.bufOff = buf[:n], f.pos
	if n == 0 {
		return 0, f.fail("read", err)
	}
	m := copy(p, f.buf)
	f.pos += int64(m)
	return m, nil
}

// readBuffered serves a [File.Read] from the read-ahead buffer. A hit needs no
// request, so it skips begin, whose context, AfterFunc registration and closure
// cost about seven allocations per call, which is most of the cost of a 32 KiB
// [File.Read] out of a 256 KiB buffer. It declines (ok false) whenever the slow
// path has something to say: an empty p, a closed file or file system, a
// finished ctx, or a miss.
func (f *File) readBuffered(ctx context.Context, p []byte) (n int, ok bool) {
	if len(p) == 0 || f.closed.Load() || f.c.closed.Load() || (ctx != nil && ctx.Err() != nil) {
		return 0, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pos < f.bufOff || f.pos >= f.bufOff+int64(len(f.buf)) {
		return 0, false
	}
	n = copy(p, f.buf[f.pos-f.bufOff:])
	f.pos += int64(n)
	return n, true
}

// ReadAt reads len(p) bytes at offset off without changing the current
// offset. At the end of the file it returns the bytes read and [io.EOF].
func (f *File) ReadAt(p []byte, off int64) (int, error) { return f.ReadAtContext(nil, p, off) } //nolint:staticcheck // nil means no cancellation

// ReadAtContext is like [File.ReadAt] and honours ctx.
func (f *File) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if f.info.dir {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: fmt.Errorf("%w: %w", fs.ErrInvalid, errIsDir)}
	}
	ctx, done, err := f.begin(ctx, "read")
	if err != nil {
		return 0, err
	}
	defer done()
	if off < 0 {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: fmt.Errorf("%w: negative offset", fs.ErrInvalid)}
	}
	n, err := f.readAt(ctx, p, off)
	return n, f.fail("read", err)
}

// readAt reads through the range reader in pieces of at most MaxRangeBytes.
func (f *File) readAt(ctx context.Context, p []byte, off int64) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p[:min(int64(len(p)), f.c.opts.MaxRangeBytes)]
		n, err := f.rr.ReadAtContext(ctx, chunk, off)
		total += n
		p = p[n:]
		off += int64(n)
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// fail wraps err for the caller; [io.EOF] passes through unchanged.
func (f *File) fail(op string, err error) error {
	if err == nil || err == io.EOF { //nolint:errorlint // io.EOF is returned as is by contract
		return err
	}
	if f.closed.Load() {
		err = fs.ErrClosed
	}
	return f.c.pathError(op, f.name, err)
}

func (f *File) begin(ctx context.Context, op string) (context.Context, context.CancelFunc, error) {
	if f.closed.Load() {
		return nil, nil, &fs.PathError{Op: op, Path: f.name, Err: fs.ErrClosed}
	}
	return f.c.begin(ctx, op, f.name)
}

// Seek sets the offset for the next [File.Read]. [io.SeekEnd] is relative to
// the size the server reported at Open; it fails when the server reported none.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(nil, offset, whence) //nolint:staticcheck // nil means no cancellation
}

// SeekContext is like [File.Seek]. It sends no request, so ctx only matters if
// it is already done.
func (f *File) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if f.info.dir {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: %w", fs.ErrInvalid, errIsDir)}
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
			return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: the server did not report the size", fs.ErrInvalid)}
		}
		base = f.info.size
	default:
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: whence %d", fs.ErrInvalid, whence)}
	}
	if offset > 0 && base > math.MaxInt64-offset || base+offset < 0 {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: offset out of range", fs.ErrInvalid)}
	}
	f.pos = base + offset
	return f.pos, nil
}

// ReadDir reads directory entries like [io/fs.ReadDirFile].
func (f *File) ReadDir(n int) ([]fs.DirEntry, error) { return f.ReadDirContext(nil, n) } //nolint:staticcheck // nil means no cancellation

// ReadDirContext reads directory entries like [io/fs.ReadDirFile]. The first
// call sends one PROPFIND with Depth 1 and keeps the entries, sorted by
// name; later calls page through them. On a regular file it fails with an
// error matching [io/fs.ErrInvalid].
func (f *File) ReadDirContext(ctx context.Context, n int) ([]fs.DirEntry, error) {
	if !f.info.dir {
		if err := ctxErr(ctx, "readdir", f.name); err != nil {
			return nil, err
		}
		return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: fmt.Errorf("%w: %w", fs.ErrInvalid, errNotDir)}
	}
	ctx, done, err := f.begin(ctx, "readdir")
	if err != nil {
		return nil, err
	}
	defer done()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.listed {
		ents, err := f.fsys.list(ctx, f.name)
		if err != nil {
			return nil, f.fail("readdir", err)
		}
		f.listing, f.listed = ents, true
	}
	rest := f.listing[f.dirPos:]
	if n > 0 {
		if len(rest) == 0 {
			return nil, io.EOF
		}
		rest = rest[:min(n, len(rest))]
	}
	f.dirPos += len(rest)
	out := make([]fs.DirEntry, len(rest))
	for i, e := range rest {
		out[i] = e
	}
	return out, nil
}

// Close releases the file. Like os.File, a second Close reports
// [io/fs.ErrClosed].
func (f *File) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		return &fs.PathError{Op: "close", Path: f.name, Err: fs.ErrClosed}
	}
	f.mu.Lock()
	f.buf, f.listing = nil, nil
	f.mu.Unlock()
	if f.slot {
		f.c.slots.Release()
	}
	return nil
}

// ctxErr returns a *fs.PathError wrapping ctx.Err() if ctx is done.
func ctxErr(ctx context.Context, op, name string) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return &fs.PathError{Op: op, Path: name, Err: err}
	}
	return nil
}
