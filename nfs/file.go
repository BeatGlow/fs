package nfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// dirPageBytes is the READDIR reply size asked for per page.
const dirPageBytes = 32 << 10

type fileInfo struct {
	name    string
	attr    proto.Attr
	otherFS bool
}

// newInfo returns the FileInfo of a. The file ID carries the file system ID
// when a is not on the same file system as the export root.
func (c *core) newInfo(name string, a proto.Attr) *fileInfo {
	return &fileInfo{name: name, attr: a, otherFS: a.FSID != c.rootFSID}
}

func (fi *fileInfo) Name() string        { return fi.name }
func (fi *fileInfo) Size() int64         { return int64(min(fi.attr.Size, math.MaxInt64)) } //nolint:gosec // clamped
func (fi *fileInfo) ModTime() time.Time  { return fi.attr.MTime }
func (fi *fileInfo) IsDir() bool         { return fi.attr.Type == proto.TypeDir }
func (fi *fileInfo) Mode() gofs.FileMode { return fi.attr.Mode | typeBits(fi.attr.Type) }

// Sys returns a *[Attr] holding a copy of the server's attributes.
func (fi *fileInfo) Sys() any { a := fi.attr; return &a }

// FileID is the server's file ID in decimal, prefixed with "major.minor:"
// of the file system ID when the file is not on the export's file system.
func (fi *fileInfo) FileID() string {
	id := strconv.FormatUint(fi.attr.FileID, 10)
	if fi.otherFS {
		return fmt.Sprintf("%d.%d:%s", fi.attr.FSID[0], fi.attr.FSID[1], id)
	}
	return id
}

// Version is the server's change attribute, or empty when it has none.
func (fi *fileInfo) Version() string {
	if fi.attr.Change == 0 {
		return ""
	}
	return strconv.FormatUint(fi.attr.Change, 10)
}

func (fi *fileInfo) String() string { return gofs.FormatFileInfo(fi) }

func typeBits(t proto.FileType) gofs.FileMode {
	switch t {
	case proto.TypeDir:
		return gofs.ModeDir
	case proto.TypeSymlink:
		return gofs.ModeSymlink
	case proto.TypeOther:
		return gofs.ModeIrregular
	}
	return 0
}

type dirEntry struct{ info *fileInfo }

func (e dirEntry) Name() string                 { return e.info.name }
func (e dirEntry) IsDir() bool                  { return e.info.IsDir() }
func (e dirEntry) Type() gofs.FileMode          { return e.info.Mode().Type() }
func (e dirEntry) Info() (gofs.FileInfo, error) { return e.info, nil }
func (e dirEntry) String() string               { return gofs.FormatDirEntry(e) }

// dirState is the paging state of an open directory.
type dirState struct {
	cookie  uint64
	verf    [8]byte
	started bool
	eof     bool
	pending []gofs.DirEntry

	restarts int
	seen     map[string]struct{} // names already listed, to skip repeats after a restart

	pages   int                 // READDIR pages fetched, over all restarts
	cookies map[uint64]struct{} // cookies requested since the last restart, to catch a server that loops
}

// Limits on one open directory's listing. A server that never answers eof,
// or keeps inventing names, must not make ReadDir allocate without bound.
const (
	maxDirEntries = 1 << 20
	maxDirPages   = 1 << 18
)

// errDirLimit reports a listing that exceeds maxDirEntries or maxDirPages.
var errDirLimit = fmt.Errorf("%w: directory listing too large", gofs.ErrInvalid)

// maxDirRestarts bounds how often one open directory restarts its listing
// because the server rejected the cookie.
const maxDirRestarts = 3

// File is an open file or directory. It implements [io/fs.File],
// [io.ReaderAt] and [io.Seeker] for regular files, and [io/fs.ReadDirFile]
// for directories. Methods are safe for concurrent use.
type File struct {
	c     *core
	name  string
	entry proto.Entry
	info  *fileInfo

	// crossed is set for a directory that is the first of its file system
	// below the pseudo-root; see [core.markEntry].
	crossed bool

	of  proto.OpenFile // regular files
	dir *dirState      // directories

	closed atomic.Bool
	mu     sync.Mutex // guards pos and dir
	pos    int64

	ra readAhead
}

// PreferredReadSize is the read size that suits the server; package
// [github.com/BeatGlow/fs] uses it as the [io.Copy] buffer size.
func (f *File) PreferredReadSize() int { return int(f.c.b.MaxRead()) }

var (
	_ gofs.ReadDirFile = (*File)(nil)
	_ fs.IdentityInfo  = (*fileInfo)(nil)
	_ io.ReaderAt      = (*File)(nil)
	_ io.Seeker        = (*File)(nil)
)

func (f *File) err(op string, err error) error {
	if f.isClosed() {
		err = gofs.ErrClosed
	}
	return f.c.pathError(op, f.name, f.c.markEntry(err, f.crossed && f.dir != nil))
}

// Stat returns the file info as of Open.
func (f *File) Stat() (gofs.FileInfo, error) {
	if f.isClosed() {
		return nil, &gofs.PathError{Op: "stat", Path: f.name, Err: gofs.ErrClosed}
	}
	return f.info, nil
}

// Read reads from the current offset.
func (f *File) Read(p []byte) (int, error) { return f.ReadContext(nil, p) } //nolint:staticcheck // nil means no cancellation

// ReadContext is like [File.Read] and honours ctx.
func (f *File) ReadContext(ctx context.Context, p []byte) (int, error) {
	if f.of == nil {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: errIsDir}
	}
	ctx, done, err := f.c.begin(ctx, "read", f.name)
	if err != nil {
		return 0, err
	}
	defer done()
	if f.closed.Load() {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: gofs.ErrClosed}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	n, eof, err := f.ra.read(ctx, p, f.pos)
	f.pos += int64(n)
	switch {
	case err != nil:
		return n, f.err("read", err)
	case n == 0 && eof:
		return 0, io.EOF
	}
	return n, nil
}

// ReadAt reads len(p) bytes at offset off without changing the current
// offset. At the end of the file it returns the bytes read and [io.EOF].
func (f *File) ReadAt(p []byte, off int64) (int, error) { return f.ReadAtContext(nil, p, off) } //nolint:staticcheck // nil means no cancellation

// ReadAtContext is like [File.ReadAt] and honours ctx.
func (f *File) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if f.of == nil {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: errIsDir}
	}
	ctx, done, err := f.c.begin(ctx, "read", f.name)
	if err != nil {
		return 0, err
	}
	defer done()
	if f.closed.Load() {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: gofs.ErrClosed}
	}
	if off < 0 {
		return 0, &gofs.PathError{Op: "read", Path: f.name, Err: fmt.Errorf("%w: negative offset", gofs.ErrInvalid)}
	}
	n, eof, err := f.ra.read(ctx, p, off)
	switch {
	case err != nil:
		return n, f.err("read", err)
	case n < len(p) && eof:
		return n, io.EOF
	}
	return n, nil
}

// Seek sets the offset for the next [File.Read]. [io.SeekEnd] is relative to
// the size reported when the file was opened.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(nil, offset, whence) //nolint:staticcheck // nil means no cancellation
} //nolint:staticcheck // nil means no cancellation

// SeekContext is like [File.Seek]. It makes no server call, so ctx only matters
// if it is already done.
func (f *File) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if f.of == nil {
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: errIsDir}
	}
	_, done, err := f.c.begin(ctx, "seek", f.name)
	if err != nil {
		return 0, err
	}
	done()
	if f.closed.Load() {
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: gofs.ErrClosed}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var base int64
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		base = f.pos
	case io.SeekEnd:
		base = f.info.Size()
	default:
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: whence %d", gofs.ErrInvalid, whence)}
	}
	if offset > 0 && base > math.MaxInt64-offset || base+offset < 0 {
		return 0, &gofs.PathError{Op: "seek", Path: f.name, Err: fmt.Errorf("%w: offset out of range", gofs.ErrInvalid)}
	}
	if base+offset != f.pos {
		f.ra.reset()
	}
	f.pos = base + offset
	return f.pos, nil
}

// Close releases the file. Like [os.File], a second Close reports
// [io/fs.ErrClosed].
func (f *File) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		return &gofs.PathError{Op: "close", Path: f.name, Err: gofs.ErrClosed}
	}
	if f.of != nil {
		defer f.c.release()
		f.ra.stop()
		if err := f.of.Close(context.Background()); err != nil {
			return f.c.pathError("close", f.name, err)
		}
	}
	return nil
}

// ReadDir implements [io/fs.ReadDirFile]. Entries come in server order.
func (f *File) ReadDir(n int) ([]gofs.DirEntry, error) { return f.ReadDirContext(nil, n) } //nolint:staticcheck // nil means no cancellation

// ReadDirContext is like [File.ReadDir] and honours ctx.
func (f *File) ReadDirContext(ctx context.Context, n int) ([]gofs.DirEntry, error) {
	if f.dir == nil {
		return nil, &gofs.PathError{Op: "readdir", Path: f.name, Err: errNotDir}
	}
	ctx, done, err := f.c.begin(ctx, "readdir", f.name)
	if err != nil {
		return nil, err
	}
	defer done()
	if f.closed.Load() {
		return nil, &gofs.PathError{Op: "readdir", Path: f.name, Err: gofs.ErrClosed}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.dir
	for !d.eof && (n <= 0 || len(d.pending) < n) {
		if err := f.fill(ctx); err != nil {
			return nil, f.err("readdir", err)
		}
	}
	take := len(d.pending)
	if n > 0 {
		take = min(n, take)
	}
	out := d.pending[:take:take]
	d.pending = d.pending[take:]
	if n > 0 && len(out) == 0 {
		return nil, io.EOF
	}
	return out, nil
}

// fill reads one READDIR page into the pending list.
func (f *File) fill(ctx context.Context) error {
	d := f.dir
	ents, next, eof, err := f.c.b.ReadDir(ctx, f.entry.Handle, d.cookie, d.verf, dirPageBytes)
	if isStaleCookie(err) && d.restarts < maxDirRestarts {
		// The directory changed under the listing. Start over and skip the
		// names that were already returned.
		d.restarts++
		d.cookie, d.verf, d.eof, d.cookies = 0, [8]byte{}, false, nil
		return nil
	}
	if err != nil {
		return err
	}
	if len(ents) == 0 && !eof {
		return fmt.Errorf("readdir made no progress: %w", io.ErrNoProgress)
	}
	if d.pages++; d.pages > f.c.dirLimits.pages {
		return fmt.Errorf("readdir: more than %d pages: %w", f.c.dirLimits.pages, errDirLimit)
	}
	if d.cookies == nil {
		d.cookies = map[uint64]struct{}{d.cookie: {}}
	}
	if len(ents) > 0 {
		last := ents[len(ents)-1].Cookie
		if _, again := d.cookies[last]; again && !eof {
			// The server answered with a cookie it already gave us (or with the
			// start cookie), so asking again would repeat this page.
			return fmt.Errorf("readdir repeats cookie %d: %w", last, io.ErrNoProgress)
		}
		d.cookies[last] = struct{}{}
		d.cookie = last
	}
	d.verf, d.eof, d.started = next, eof, true
	fresh := 0
	for _, e := range ents {
		if _, dup := d.seen[e.Name]; dup {
			continue
		}
		fresh++
		info, err := f.entryInfo(ctx, e)
		if errors.Is(err, gofs.ErrNotExist) {
			continue // removed since it was listed
		}
		if err != nil {
			return err
		}
		if len(d.seen) >= f.c.dirLimits.entries {
			return fmt.Errorf("readdir: more than %d entries: %w", f.c.dirLimits.entries, errDirLimit)
		}
		if d.seen == nil {
			d.seen = make(map[string]struct{})
		}
		d.seen[e.Name] = struct{}{}
		d.pending = append(d.pending, dirEntry{info})
	}
	if fresh == 0 && !eof && d.restarts == 0 {
		// Without a restart every name of a page is new, so a page of names
		// we have listed already means the server is going in circles.
		return fmt.Errorf("readdir page has no new entries: %w", io.ErrNoProgress)
	}
	return nil
}

// isStaleCookie reports whether err says that the server no longer accepts
// the cookie or its verifier (NFS4ERR_BAD_COOKIE, NFS4ERR_NOT_SAME).
func isStaleCookie(err error) bool {
	var se *proto.StatusError
	return errors.As(err, &se) && (se.Status == proto.StatusBadCookie || se.Status == proto.StatusNotSame)
}

// entryInfo returns the info for a listed entry, asking the server when the
// listing did not carry attributes.
func (f *File) entryInfo(ctx context.Context, e proto.DirEntry) (*fileInfo, error) {
	if e.Attr != nil {
		return f.c.newInfo(e.Name, *e.Attr), nil
	}
	ents, err := f.c.b.LookupPath(ctx, f.entry.Handle, []string{e.Name})
	if err != nil {
		return nil, err
	}
	return f.c.newInfo(e.Name, ents[0].Attr), nil
}

// isClosed reports whether f or its file system is closed.
func (f *File) isClosed() bool { return f.closed.Load() || f.c.closed.Load() }
