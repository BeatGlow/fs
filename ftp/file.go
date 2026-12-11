package ftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/data"
	"github.com/BeatGlow/fs/ftp/internal/list"
)

// preferredReadSize is the read size [File] suggests for [io.Copy].
const preferredReadSize = 64 << 10

// stream is an open RETR transfer at a known offset, with the control
// connection it runs on.
type stream struct {
	cn   *conn
	tr   *data.Transfer
	off  int64
	last time.Time

	// fl holds the stream to minThroughput over the bytes from offset from
	// on. Its start moves forward by the time the stream sat parked, so
	// only time spent in transfer reads counts, not the caller's pauses.
	fl   *floor
	from int64
}

// File is an open file or directory. A regular file implements
// [io/fs.File], [io.ReaderAt] and [io.Seeker]; a directory implements
// [io/fs.ReadDirFile]. All methods are safe for concurrent use.
//
// FTP has no random access: a read at an offset is REST and RETR on a new
// data connection, and the transfer runs until the end of the file. A File
// keeps one such transfer open between reads, so sequential reads cost one
// transfer in all. A read that jumps forward by at most
// [Options.SkipThreshold] reads and discards the gap; any other jump starts
// a new transfer, which takes a few round trips. Concurrent ReadAt calls
// that do not continue the open transfer start transfers of their own, each
// on its own connection from the pool. An open transfer that is not read
// for [Options.StreamIdle] is ended and its connection returned.
//
// A transfer that starts after the first one first asks MLST, when the
// server has it, whether the size, modification time or unique fact still
// match what Open saw, and fails with fs.ErrChanged if they don't.
//
// A file no larger than [Options.SmallFile] is read whole on first use and
// served from memory.
type File struct {
	c    *core
	name string
	real string // server path
	info *fileInfo
	dir  bool
	slot bool // holds an open-file slot, freed by the first Close

	closed atomic.Bool

	streamed atomic.Bool // a transfer has started; later ones check the file first

	mu      lock // guards pos and the listing; held across a transfer
	pos     int64
	listed  bool
	listing []fs.DirEntry
	dirPos  int

	smu   sync.Mutex // guards cur, live and timer
	cur   *stream
	timer *time.Timer
	live  int // streams started and not yet released, parked or in use

	small     lock // guards cache; held across the load
	cache     []byte
	cacheDone bool
}

// lock is a mutex whose wait ends with a context. The File's locks are held
// across network I/O, and a caller with a deadline must not wait on another
// caller's stalled transfer beyond it. Make one with [newLock].
type lock chan struct{}

func newLock() lock { return make(lock, 1) }

// acquire takes the lock, or returns ctx.Err() when ctx ends first. A free
// lock is taken even if ctx is done.
func (l lock) acquire(ctx context.Context) error {
	select {
	case l <- struct{}{}:
		return nil
	default:
	}
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l lock) release() { <-l }

// PreferredReadSize is the read size that suits the file; package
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

// sizeClass says how far the size the server stated can be trusted.
type sizeClass int

const (
	// sizeNone: no size, or one from a LIST line (for a link it is the
	// link's own length), or for something that is not a regular file. A
	// transfer is not held to it.
	sizeNone sizeClass = iota

	// sizeFact: the size fact of MLSD or MLST. RFC 3659 §7.5.7 allows it
	// to be approximate, so a transfer that ends at another length is
	// checked with SIZE before it counts as cut short or changed.
	sizeFact

	// sizeExact: a SIZE reply (RFC 3659 §4), exact for the transfer.
	sizeExact
)

// sizeClass classifies the size the server stated for the file.
func (fi *fileInfo) sizeClass() sizeClass {
	switch {
	case !fi.e.HasSize || fi.e.Type != list.TypeFile || fi.e.Approx:
		return sizeNone
	case fi.e.SizeExact:
		return sizeExact
	}
	return sizeFact
}

// exactSize returns the size when a SIZE reply gave it for a regular file.
func (fi *fileInfo) exactSize() (int64, bool) {
	return fi.e.Size, fi.sizeClass() == sizeExact
}

// checkLength compares the length a transfer has reached with an exact
// size. More data than that means the file changed; with eof set, a
// transfer that ended early, which a server may still confirm with 226, is
// cut short. Any other size is not held to here; see core.checkEnd.
func (fi *fileInfo) checkLength(got int64, eof bool) error {
	size, ok := fi.exactSize()
	switch {
	case !ok:
		return nil
	case got > size:
		return fmt.Errorf("ftp: %w", fs.ErrChanged)
	case eof && got < size:
		return fmt.Errorf("%w: %d of %d bytes", data.ErrTruncated, got, size)
	}
	return nil
}

// checkEnd checks a transfer that ended cleanly at got bytes against the
// size the server stated. Against an exact size it is checkLength. A size
// fact or a LIST size may be approximate, so when got differs from it, checkEnd
// asks SIZE on cn, which is idle now that the transfer's final reply is in. If
// SIZE matches got, the transfer is whole; if it names another length, the
// transfer was cut short (got less) or the file changed (got more). A server
// that has no SIZE, or answers it with an error reply, cannot contradict the
// data, which is then accepted. When SIZE fails because the connection fails,
// the mismatch stays unchecked and the transfer is reported as cut short.
func (c *core) checkEnd(ctx context.Context, cn *conn, fi *fileInfo, p string, got int64) error {
	class := fi.sizeClass()
	if class == sizeNone && fi.e.HasSize && fi.e.Type == list.TypeFile && fi.e.Approx {
		class = sizeFact // a size from a LIST line is no better than a size fact
	}
	switch class {
	case sizeExact:
		return fi.checkLength(got, true)
	case sizeFact:
		if got == fi.e.Size || c.noSIZE.Load() {
			return nil
		}
		if cn.Broken() {
			return fmt.Errorf("%w: %d of %d bytes, SIZE not asked on a broken connection", data.ErrTruncated, got, fi.e.Size)
		}
		sctx, cancel := context.WithTimeout(ctx, c.opts.CallTimeout)
		defer cancel()
		r, err := cn.Cmd(sctx, "SIZE", p)
		switch {
		case err != nil && ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			// A lost connection cannot confirm the data, and a forged end of
			// a TLS stream looks like a clean one.
			return fmt.Errorf("%w: %d of %d bytes, SIZE failed: %w", data.ErrTruncated, got, fi.e.Size, err)
		case isUnsupportedCode(r.Code):
			c.refused(ctx, &c.noSIZE, "SIZE")
			return nil
		case r.Code != 213:
			return nil
		}
		n, perr := strconv.ParseInt(strings.TrimSpace(r.Msg()), 10, 64)
		switch {
		case perr != nil || n < 0 || n == got:
			return nil
		case got > n:
			return fmt.Errorf("ftp: %w", fs.ErrChanged)
		}
		return fmt.Errorf("%w: %d of %d bytes", data.ErrTruncated, got, n)
	}
	return nil
}

// smallFile reports whether the file is served from memory.
func (f *File) smallFile() bool {
	s := f.info.Size()
	return f.c.opts.SmallFile > 0 && f.info.hasSize() && s > 0 && s <= f.c.opts.SmallFile
}

// loadSmall reads the whole file into memory once.
func (f *File) loadSmall(ctx context.Context) ([]byte, error) {
	if err := f.small.acquire(ctx); err != nil {
		return nil, err
	}
	defer f.small.release()
	if f.cacheDone {
		return f.cache, nil
	}
	var b []byte
	err := f.c.call(ctx, func(ctx context.Context, cn *conn) error {
		ctx, cancel := context.WithTimeout(ctx, f.c.wholeFileTimeout(f.info.Size(), true))
		defer cancel()
		tr, err := f.c.open(ctx, cn, data.Request{Cmd: "RETR", Arg: f.real})
		if err != nil {
			return err
		}
		limit := f.c.opts.SmallFile
		if size, ok := f.info.exactSize(); ok {
			limit = min(limit, size)
		}
		b, err = readCapped(ctx, tr, limit, f.info.Size(), newFloor(f.c.opts.CallTimeout))
		if !tr.Close() {
			cn.MarkBroken()
		}
		if errors.Is(err, errOverLimit) {
			// The size reported at Open was at most SmallFile.
			return fmt.Errorf("ftp: %w", fs.ErrChanged)
		}
		if err == nil {
			err = f.c.checkEnd(ctx, cn, f.info, f.real, int64(len(b)))
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	f.cache, f.cacheDone = b, true
	return b, nil
}

// readAt reads into p at off. With full set it fills p unless the file
// ends ([io.ReaderAt]); without, it returns what one read of the transfer
// gives ([io.Reader]).
func (f *File) readAt(ctx context.Context, p []byte, off int64, full bool) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if f.smallFile() {
		b, err := f.loadSmall(ctx)
		if err != nil {
			return 0, err
		}
		if off >= int64(len(b)) {
			return 0, io.EOF
		}
		n := copy(p, b[off:])
		if n < len(p) && full {
			return n, io.EOF
		}
		return n, nil
	}
	if f.info.hasSize() && off >= f.info.Size() && (f.info.sizeClass() == sizeExact || !f.parkedAt(off)) {
		// Servers disagree on REST past the end (226, 451, 554); the size
		// already answers. A size that may be approximate does not end a
		// transfer that is still running at off.
		return 0, io.EOF
	}
	s, err := f.streamAt(ctx, off)
	if err != nil {
		return 0, err
	}
	var n int
	var fl *floor
	if full {
		fl = newFloor(f.c.opts.CallTimeout)
	}
	for n < len(p) {
		m, err := s.tr.Read(ctx, p[n:])
		n += m
		s.off += int64(m)
		eof := errors.Is(err, io.EOF)
		cerr := f.info.checkLength(s.off, false)
		if cerr == nil && eof {
			cerr = f.c.checkEnd(ctx, s.cn, f.info, f.real, s.off)
		}
		if cerr != nil {
			if size, ok := f.info.exactSize(); ok && s.off > size {
				n -= int(s.off - size) // what came beyond the size is not returned
			}
			f.release(s)
			return n, cerr
		}
		if eof {
			f.release(s)
			return n, io.EOF
		}
		if err != nil {
			f.release(s)
			return n, err
		}
		if s.fl.exceeded(s.off - s.from) {
			f.release(s)
			return n, s.fl.err()
		}
		if !full && m > 0 {
			break
		}
		if fl.exceeded(int64(n)) {
			f.release(s)
			return n, fl.err()
		}
	}
	s.last = time.Now()
	f.park(s)
	return n, nil
}

// parkedAt reports whether the parked stream is at offset off.
func (f *File) parkedAt(off int64) bool {
	f.smu.Lock()
	defer f.smu.Unlock()
	return f.cur != nil && f.cur.off == off
}

// streamAt returns a stream positioned at off: the parked one if it is
// there or a short skip before it, else a new one.
func (f *File) streamAt(ctx context.Context, off int64) (*stream, error) {
	s := f.take()
	if s != nil {
		gap := off - s.off
		if gap < 0 || gap > f.c.opts.SkipThreshold || time.Since(s.last) > f.c.opts.StreamIdle {
			f.release(s)
			s = nil
		}
	}
	if s == nil {
		var err error
		if s, err = f.start(ctx, off); err != nil {
			return nil, err
		}
	} else {
		s.fl.start = s.fl.start.Add(time.Since(s.last))
	}
	if err := f.skip(ctx, s, off); err != nil {
		f.release(s)
		return nil, err
	}
	return s, nil
}

// skipBufSize is the size of the buffers skip reads into.
const skipBufSize = 32 << 10

// skipBufs holds the buffers skip discards into, so that a forward skip
// does not allocate.
var skipBufs = sync.Pool{New: func() any { return new([skipBufSize]byte) }}

// skip reads and discards from s up to off.
func (f *File) skip(ctx context.Context, s *stream, off int64) error {
	if s.off >= off {
		return nil
	}
	arr := skipBufs.Get().(*[skipBufSize]byte) //nolint:forcetypeassert // the pool holds only this type
	defer skipBufs.Put(arr)
	buf := arr[:]
	fl, from := newFloor(f.c.opts.CallTimeout), s.off
	for s.off < off {
		n, err := s.tr.Read(ctx, buf[:min(int64(len(buf)), off-s.off)])
		s.off += int64(n)
		if cerr := f.info.checkLength(s.off, errors.Is(err, io.EOF)); cerr != nil {
			return cerr
		}
		if err != nil {
			return err // io.EOF: the file ends before off
		}
		if fl.exceeded(s.off - from) {
			return fl.err()
		}
	}
	return nil
}

// start opens a new transfer at off. Without REST it starts at 0 and the
// caller skips, which is allowed only up to SkipThreshold.
func (f *File) start(ctx context.Context, off int64) (*stream, error) {
	t0 := time.Now()
	for attempt := 1; ; attempt++ {
		rest := off
		if f.c.noREST.Load() {
			if off > f.c.opts.SkipThreshold {
				return nil, ErrNoRestart
			}
			rest = 0
		}
		cn, err := f.c.get(ctx)
		if err != nil {
			return nil, err
		}
		if f.streamed.Load() {
			if err := f.verify(ctx, cn); err != nil {
				f.c.pool.Put(cn)
				if errors.Is(err, fs.ErrChanged) || !f.c.retry(ctx, err, attempt, t0) {
					return nil, err
				}
				continue
			}
		}
		tr, err := f.c.open(ctx, cn, data.Request{Cmd: "RETR", Arg: f.real, Offset: rest})
		if err == nil {
			s := &stream{cn: cn, tr: tr, off: rest, last: time.Now(), fl: newStreamFloor(f.c.opts.CallTimeout), from: rest}
			f.started()
			f.streamed.Store(true)
			return s, nil
		}
		// Read before Put: once the connection is back in the pool another
		// goroutine may use it.
		noREST := cn.st.NoREST
		f.c.pool.Put(cn)
		if noREST && rest > 0 {
			f.c.noREST.Store(true)
			if off <= f.c.opts.SkipThreshold {
				continue
			}
			return nil, ErrNoRestart
		}
		if !f.c.retry(ctx, err, attempt, t0) {
			return nil, err
		}
	}
}

// verify asks MLST whether the file is still the one that was opened, before
// a transfer restarts in the middle of it. Only facts that the server gave
// then and gives now are compared: size, modify and unique. It does nothing
// when MLST is not available, or does not answer with a regular file. A
// file that changed fails with [github.com/BeatGlow/fs.ErrChanged].
func (f *File) verify(ctx context.Context, cn *conn) error {
	c := f.c
	if c.opts.DisableMLSD || c.noMLST.Load() {
		return nil
	}
	mctx, cancel := context.WithTimeout(ctx, c.opts.CallTimeout)
	defer cancel()
	r, err := cn.Cmd(mctx, "MLST", f.real)
	if err != nil {
		return err
	}
	switch {
	case r.Code == 250:
	case isUnsupportedCode(r.Code):
		c.refused(ctx, &c.noMLST, "MLST")
		return nil
	default:
		return nil // the RETR that follows says what is wrong
	}
	now, perr := list.ParseMLST(r.Lines)
	if perr != nil {
		return nil
	}
	was := &f.info.e
	changed := now.Type == list.TypeDir ||
		now.Type == list.TypeFile && !was.Approx &&
			(was.HasSize && now.HasSize && was.Size != now.Size ||
				!was.ModTime.IsZero() && !now.ModTime.IsZero() && !was.ModTime.Equal(now.ModTime) ||
				was.Unique != "" && now.Unique != "" && was.Unique != now.Unique)
	if changed {
		return fmt.Errorf("ftp: %w", fs.ErrChanged)
	}
	return nil
}

// started counts a new stream and registers the file with the core, so
// that [File.Close] of the FS can end it.
func (f *File) started() {
	f.smu.Lock()
	defer f.smu.Unlock()
	f.live++
	f.c.filesMu.Lock()
	f.c.files[f] = struct{}{}
	f.c.filesMu.Unlock()
}

// ended counts a released stream. The file leaves the core's list with
// its last stream: a parked stream of a file whose other stream just
// ended must still be cut by [File.Close] of the FS.
func (f *File) ended() {
	f.smu.Lock()
	defer f.smu.Unlock()
	f.live--
	if f.live > 0 {
		return
	}
	f.c.filesMu.Lock()
	delete(f.c.files, f)
	f.c.filesMu.Unlock()
}

// take removes the parked stream, if any.
func (f *File) take() *stream {
	f.smu.Lock()
	defer f.smu.Unlock()
	s := f.cur
	f.cur = nil
	if f.timer != nil {
		f.timer.Stop()
	}
	return s
}

// park keeps s for the next read. If another stream is parked, or the file
// is closed, s is released instead.
func (f *File) park(s *stream) {
	f.smu.Lock()
	if f.cur != nil || f.closed.Load() || f.c.closed.Load() {
		f.smu.Unlock()
		f.release(s)
		return
	}
	f.cur = s
	if f.timer == nil {
		f.timer = time.AfterFunc(f.c.opts.StreamIdle, f.expire)
	} else {
		f.timer.Reset(f.c.opts.StreamIdle)
	}
	f.smu.Unlock()
}

// expire ends a parked stream that sat idle.
func (f *File) expire() {
	f.smu.Lock()
	s := f.cur
	if s != nil && time.Since(s.last) < f.c.opts.StreamIdle {
		s = nil // parked again since the timer was set
	} else {
		f.cur = nil
	}
	f.smu.Unlock()
	if s != nil {
		f.release(s)
	}
}

// release ends s and returns its connection to the pool, or closes it when
// the transfer could not be ended cleanly.
func (f *File) release(s *stream) {
	if s.tr.Close() {
		f.c.pool.Put(s.cn)
	} else {
		f.c.pool.Discard(s.cn)
	}
	f.ended()
}

// dropStream ends the parked stream. With hard set it cuts the connection
// instead of aborting the transfer politely.
func (f *File) dropStream(hard bool) {
	s := f.take()
	if s == nil {
		return
	}
	if hard {
		s.cn.Interrupt()
	}
	f.release(s)
}

// Read reads from the current offset.
func (f *File) Read(p []byte) (int, error) { return f.ReadContext(nil, p) } //nolint:staticcheck // nil means no cancellation

// ReadContext is like [File.Read] and honours ctx.
func (f *File) ReadContext(ctx context.Context, p []byte) (int, error) {
	if f.dir {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: errIsDir}
	}
	ctx, done, err := f.begin(ctx, "read")
	if err != nil {
		return 0, err
	}
	defer done()
	if err := f.mu.acquire(ctx); err != nil {
		return 0, f.fail("read", err)
	}
	defer f.mu.release()
	n, err := f.readAt(ctx, p, f.pos, false)
	f.pos += int64(n)
	if errors.Is(err, io.EOF) && n > 0 {
		err = nil
	}
	return n, f.fail("read", err)
}

// ReadAt reads len(p) bytes at offset off without changing the current
// offset. At the end of the file it returns the bytes read and [io.EOF].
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
	n, err := f.readAt(ctx, p, off, true)
	return n, f.fail("read", err)
}

// Seek sets the offset for the next [File.Read]. It sends nothing: the next
// [File.Read] continues the open transfer or starts one. [io.SeekEnd] is
// relative to the size reported at Open, and fails when the server reported
// none.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(nil, offset, whence) //nolint:staticcheck // nil means no cancellation
}

// SeekContext is like [File.Seek]. ctx only matters if it is already done.
func (f *File) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if f.dir {
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: %w", gofs.ErrInvalid, errIsDir)}
	}
	ctx, done, err := f.begin(ctx, "seek")
	if err != nil {
		return 0, err
	}
	defer done()
	if err := f.mu.acquire(ctx); err != nil {
		return 0, f.fail("seek", err)
	}
	defer f.mu.release()
	var base int64
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		base = f.pos
	case io.SeekEnd:
		if !f.info.hasSize() {
			return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: the server did not report the size", gofs.ErrInvalid)}
		}
		base = f.info.Size()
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
	if err := f.mu.acquire(ctx); err != nil {
		return nil, f.fail("readdir", err)
	}
	defer f.mu.release()
	if !f.listed {
		ents, err := f.c.readDir(ctx, f.real)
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

// Close ends the file's transfer, if one is open, and returns its
// connection. Like os.File, a second Close reports [io/fs.ErrClosed].
func (f *File) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		return &gofs.PathError{Op: "close", Path: f.name, Err: gofs.ErrClosed}
	}
	// Close has no context; it waits for a transfer in flight like it did
	// when these were mutexes.
	_ = f.mu.acquire(context.Background())
	f.listing = nil
	f.mu.release()
	_ = f.small.acquire(context.Background())
	f.cache = nil
	f.small.release()
	f.dropStream(false)
	if f.slot {
		<-f.c.slots
	}
	return nil
}
