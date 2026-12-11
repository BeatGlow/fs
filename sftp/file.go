package sftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"math"
	"sync"
	"sync/atomic"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/client"
	"github.com/BeatGlow/fs/sftp/internal/session"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// File is an open file or directory. A regular file implements [io/fs.File],
// [io.ReaderAt] and [io.Seeker]; a directory implements [io/fs.ReadDirFile].
// ReadAt is safe for concurrent use; Read, Seek and ReadDir on one File
// serialize.
//
// A regular file holds one server handle and one open-file slot until
// [File.Close]. When the connection is lost and dialed again, the handle is
// gone; the next read opens the file again by its resolved path and checks
// that size and modification time are what Open saw, and fails with
// [ErrChanged] if not. It also resolves the name again and fails with
// [ErrChanged] when the path leads somewhere else than it did at Open or is
// no longer a regular file. A directory is resolved again before its
// listing is read, with the same rule. If the
// server sent no size or modification time at Open, the content is not
// compared, and the check covers only the path.
//
// Read stops at the size that Open reported, and so does Seek relative to
// the end. ReadAt asks the server and so sees a file that grew.
type File struct {
	c    *core
	fsys *FS
	name string
	real string // resolved server path
	info *fileInfo
	dir  bool

	closed atomic.Bool

	hmu sync.Mutex // guards h and gen
	h   client.Handle
	gen uint64

	mu     sync.Mutex // guards pos, buf, bufOff and the listing
	pos    int64
	buf    []byte // read-ahead data starting at bufOff
	bufOff int64

	listed  bool
	listing []fs.DirEntry
	dirPos  int
}

// open resolves name and opens it. op names the operation in errors.
func (f *FS) open(ctx context.Context, op, name string) (*File, error) {
	if err := check(op, name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, op, name)
	if err != nil {
		return nil, err
	}
	defer done()
	file := &File{c: f.c, fsys: f, name: name}
	var r resolution
	err = f.c.call(ctx, func(ctx context.Context, cn *session.Conn) (err error) {
		r, err = f.resolve(ctx, cn.Client, name)
		return err
	})
	if err != nil {
		return nil, f.c.pathError(op, name, err)
	}
	file.real, file.info = r.real, newInfo(baseName(name), r.attrs)
	if r.attrs.HasPerm() && r.attrs.IsDir() {
		file.dir = true // a directory holds no handle and no slot
		return file, nil
	}
	if r.attrs.HasPerm() && !file.info.mode.IsRegular() {
		return nil, f.c.pathError(op, name, errIrreg)
	}
	if err := f.c.acquire(ctx); err != nil {
		return nil, &gofs.PathError{Op: op, Path: name, Err: err}
	}
	err = f.c.call(ctx, func(ctx context.Context, cn *session.Conn) error {
		h, err := cn.Client.Open(ctx, r.real)
		if err != nil {
			return err
		}
		file.hmu.Lock()
		file.h, file.gen = h, cn.Gen
		file.hmu.Unlock()
		return nil
	})
	if err != nil {
		f.c.release()
		return nil, f.c.pathError(op, name, err)
	}
	return file, nil
}

// PreferredReadSize is the read size that suits the server; package
// [github.com/BeatGlow/fs] uses it as the [io.Copy] buffer size. It spans a
// whole pipelined read-ahead window.
func (f *File) PreferredReadSize() int {
	w := f.c.opts.ReadAhead
	if w <= 0 {
		w = DefaultReadAhead
	}
	return int(min(w, math.MaxInt32))
}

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
	return f.c.begin(ctx, op, f.name)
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

// handle returns the server handle valid on cn, opening the file again if
// the connection is not the one the handle came from.
func (f *File) handle(ctx context.Context, cn *session.Conn) (client.Handle, error) {
	f.hmu.Lock()
	defer f.hmu.Unlock()
	if f.closed.Load() {
		return "", gofs.ErrClosed
	}
	if f.gen == cn.Gen {
		return f.h, nil
	}
	f.c.log.Debug(ctx, "sftp reopening file after reconnect")
	// Resolve the name again: a link swapped into a path component while
	// the connection was down must not redirect the read.
	if err := f.recheck(ctx, cn.Client, false); err != nil {
		return "", err
	}
	h, err := cn.Client.Open(ctx, f.real)
	if err != nil {
		return "", err
	}
	a, err := cn.Client.FStat(ctx, h)
	if err == nil && !f.sameFile(a) {
		err = ErrChanged
	}
	if err != nil {
		_ = cn.Client.CloseHandle(ctx, h)
		return "", err
	}
	f.h, f.gen = h, cn.Gen
	return h, nil
}

// recheck resolves the file's name again and fails with an error wrapping
// [ErrChanged] unless it still leads to the real path seen at Open, and that
// is a directory when dir is set and a regular file otherwise. Other errors,
// such as a dead connection, pass through so the caller can retry.
func (f *File) recheck(ctx context.Context, cl *client.Client, dir bool) error {
	r, err := f.fsys.resolve(ctx, cl, f.name)
	switch {
	case errors.Is(err, gofs.ErrInvalid), errors.Is(err, gofs.ErrNotExist):
		return fmt.Errorf("%w: path no longer resolves inside the root: %w", ErrChanged, err)
	case err != nil:
		return err
	case r.real != f.real:
		return fmt.Errorf("%w: path now resolves elsewhere", ErrChanged)
	case !r.attrs.HasPerm():
		return nil
	case dir && !r.attrs.IsDir():
		return fmt.Errorf("%w: path is no longer a directory", ErrChanged)
	case !dir && !newInfo(baseName(f.name), r.attrs).mode.IsRegular():
		return fmt.Errorf("%w: path is no longer a regular file", ErrChanged)
	}
	return nil
}

// sameFile reports whether a still describes the file seen at Open.
func (f *File) sameFile(a wire.Attrs) bool {
	old := f.info.attrs
	if old.HasSize() && (!a.HasSize() || a.Size != old.Size) {
		return false
	}
	if old.HasTimes() && (!a.HasTimes() || a.MTime != old.MTime) {
		return false
	}
	return true
}

// readAt reads through the client: pipelined, with reconnect.
func (f *File) readAt(ctx context.Context, p []byte, off int64) (int, error) {
	var n int
	err := f.c.call(ctx, func(ctx context.Context, cn *session.Conn) error {
		h, err := f.handle(ctx, cn)
		if err != nil {
			return err
		}
		n, err = cn.Client.ReadAt(ctx, h, p, off)
		return err
	})
	return n, err
}

// Read reads from the current offset. It fetches ReadAhead bytes at a time,
// in one pipelined request, and serves small reads from that buffer.
func (f *File) Read(p []byte) (int, error) { return f.ReadContext(nil, p) } //nolint:staticcheck // nil means no cancellation

// ReadContext is like [File.Read] and honours ctx.
func (f *File) ReadContext(ctx context.Context, p []byte) (int, error) {
	if f.dir {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: errIsDir}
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
	if f.info.attrs.HasSize() && f.pos >= f.info.size {
		return 0, io.EOF
	}
	if f.pos >= f.bufOff && f.pos < f.bufOff+int64(len(f.buf)) {
		n := copy(p, f.buf[f.pos-f.bufOff:])
		f.pos += int64(n)
		return n, nil
	}
	window := f.c.opts.ReadAhead
	if window < 0 || int64(len(p)) >= window {
		n, err := f.readAt(ctx, p, f.pos)
		f.pos += int64(n)
		if errors.Is(err, io.EOF) && n > 0 {
			err = nil
		}
		return n, f.fail("read", err)
	}
	want := window
	if f.info.attrs.HasSize() {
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

// readBuffered serves a [File.Read] from the read-ahead buffer without starting
// an operation. It declines whenever the slow path has something to say: an
// empty p, a closed file or file system, a finished ctx, or a miss.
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
// offset. The range is split into READ requests that are kept in flight
// together. At the end of the file it returns the bytes read and [io.EOF].
func (f *File) ReadAt(p []byte, off int64) (int, error) { return f.ReadAtContext(nil, p, off) } //nolint:staticcheck // nil means no cancellation

// ReadAtContext is like [File.ReadAt] and honours ctx.
func (f *File) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if f.dir {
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
	n, err := f.readAt(ctx, p, off)
	return n, f.fail("read", err)
}

// Seek sets the offset for the next [File.Read]. [io.SeekEnd] is relative to
// the size the server reported at Open; it fails when the server reported none.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(nil, offset, whence) //nolint:staticcheck // nil means no cancellation
}

// SeekContext is like [File.Seek]. It sends no request, so ctx only matters if
// it is already done.
func (f *File) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if f.dir {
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
		if !f.info.attrs.HasSize() {
			return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: the server did not report the size", gofs.ErrInvalid)}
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
// call lists the whole directory, sorted by name; later calls page through
// that listing. On a regular file it fails with an error matching
// [io/fs.ErrInvalid].
func (f *File) ReadDirContext(ctx context.Context, n int) ([]fs.DirEntry, error) {
	if !f.dir {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, &gofs.PathError{Op: "readdir", Path: f.name, Err: err}
			}
		}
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
		var ents []fs.DirEntry
		err := f.c.call(ctx, func(ctx context.Context, cn *session.Conn) (err error) {
			// Resolve the name again: a path component swapped for a
			// link since Open must not lead the listing elsewhere.
			if err := f.recheck(ctx, cn.Client, true); err != nil {
				return err
			}
			ents, err = f.c.list(ctx, cn.Client, f.real)
			return err
		})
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
	return append([]fs.DirEntry(nil), rest...), nil
}

// Close releases the file and its server handle. Like [os.File], a second
// Close reports [io/fs.ErrClosed].
func (f *File) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		return &gofs.PathError{Op: "close", Path: f.name, Err: gofs.ErrClosed}
	}
	f.mu.Lock()
	f.buf, f.listing = nil, nil
	f.mu.Unlock()
	if f.dir {
		return nil
	}
	f.hmu.Lock()
	h, gen := f.h, f.gen
	f.h = ""
	f.hmu.Unlock()
	if h != "" {
		// Only a handle of the live connection is still valid.
		if cn := f.c.sess.Current(); cn != nil && cn.Gen == gen {
			ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
			err := cn.Client.CloseHandle(ctx, h)
			cancel()
			if err != nil {
				f.c.log.Debug(context.Background(), "sftp close failed")
			}
		}
	}
	f.c.release()
	return nil
}
