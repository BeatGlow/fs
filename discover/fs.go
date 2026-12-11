package discover

import (
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs"
)

// FS is the neighbourhood: a read-only file system whose root lists the
// discovered servers.
//
// The root holds one directory per server, named "<name> (<kind>)" (with " (2)"
// and so on added to make names unique). A name is chosen when the server is
// first seen and stays the same while the server is listed. Stat of such a
// directory and listing the root need no connection; its FileInfo has mode
// directory, ModTime the time the server was first seen, Sys returning a
// *ServerInfo, and, as an [fs.IdentityInfo], FileID kind+":"+ID and Version the
// change counter. Every path below a directory is served by that [Server],
// which connects on the first use and keeps the connection, so
// [fs.WalkDir](nb, "music (nfs)/Albums") connects once.
//
// A server that disappears from the network leaves the root. Files already
// open and the server's connection stay usable until the FS is closed.
//
// An FS is safe for concurrent use.
type FS struct {
	b      *browser
	closed atomic.Bool
	once   sync.Once
	cerr   error
}

var (
	_ fs.FS         = (*FS)(nil)
	_ fs.ReadDirFS  = (*FS)(nil)
	_ fs.ReadFileFS = (*FS)(nil)
	_ fs.StatFS     = (*FS)(nil)
)

// Open starts a live browser and returns the neighbourhood. ctx bounds only
// the start; browsing continues until Close. [fs.WithLogger] is inherited by
// the servers; [fs.WithCredentials] reaches them only with
// WithDiscoveredCredentials, and then every request carries the advertised
// name and the announcing source. The
// options of this package choose sources, kinds and limits, and
// WithOpenOptions passes options on to each server's [fs.Open].
//
// Open returns at once; servers appear in the root as they are found. A
// source that cannot run (no usable interface, say) is logged through the
// logger and leaves the others running.
func Open(ctx context.Context, opts ...fs.OpenOption) (*FS, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b, err := startBrowser(context.WithoutCancel(ctx), opts)
	if err != nil {
		return nil, err
	}
	return &FS{b: b}, nil
}

// Type returns "discover".
func (*FS) Type() string { return "discover" }

// Close stops browsing and closes every server opened through f. Later
// operations fail with an error wrapping [fs.ErrClosed]. Closing twice is not
// an error.
func (f *FS) Close() error {
	f.once.Do(func() {
		f.closed.Store(true)
		f.b.stop()
		var errs []error
		for _, s := range f.b.tbl.openedServers() {
			errs = append(errs, s.Close())
		}
		f.cerr = errors.Join(errs...)
	})
	return f.cerr
}

var errIsDir = errors.New("is a directory")

// split cuts name into the neighbourhood entry and the path below it. For
// the root, entry is "".
func split(name string) (entry, rest string) {
	if name == "." {
		return "", "."
	}
	entry, rest, found := strings.Cut(name, "/")
	if !found {
		rest = "."
	}
	return entry, rest
}

func (f *FS) check(ctx context.Context, op, name string) error {
	if ctx != nil && ctx.Err() != nil {
		return &fs.PathError{Op: op, Path: name, Err: ctx.Err()}
	}
	if f.closed.Load() {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrClosed}
	}
	if !gofs.ValidPath(name) {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	return nil
}

// route finds the server for name. For the root it returns nil, nil.
func (f *FS) route(op, name string) (*Server, string, error) {
	entry, rest := split(name)
	if entry == "" {
		return nil, rest, nil
	}
	s := f.b.tbl.lookup(entry)
	if s == nil {
		return nil, "", &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
	}
	return s, rest, nil
}

// fixPath rewrites the path of a *PathError to the name the caller used.
func fixPath(err error, name string) error {
	if pe, ok := err.(*fs.PathError); ok { //nolint:errorlint // exact type on purpose: wrapped errors keep their own context
		return &fs.PathError{Op: pe.Op, Path: name, Err: pe.Err}
	}
	return err
}

// Open opens the named file.
func (f *FS) Open(name string) (gofs.File, error) {
	file, err := f.OpenContext(nil, name) //nolint:staticcheck // a nil context is valid in this module
	if err != nil {
		return nil, err
	}
	return file, nil
}

// OpenContext opens the named file, connecting to the server it is on if
// needed.
func (f *FS) OpenContext(ctx context.Context, name string) (fs.File, error) {
	if err := f.check(ctx, "open", name); err != nil {
		return nil, err
	}
	s, rest, err := f.route("open", name)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return &rootDir{fs: f, entries: f.entries()}, nil
	}
	file, err := s.OpenContext(ctx, rest)
	if err != nil {
		return nil, fixPath(err, name)
	}
	if rest == "." {
		return &entryFile{File: file, info: entryInfo(s)}, nil
	}
	return file, nil
}

// Stat returns the FileInfo of the named file.
func (f *FS) Stat(name string) (fs.FileInfo, error) { return f.StatContext(nil, name) } //nolint:staticcheck // nil context is valid

// StatContext returns the FileInfo of the named file. The root and the
// server directories are answered without connecting.
func (f *FS) StatContext(ctx context.Context, name string) (fs.FileInfo, error) {
	if err := f.check(ctx, "stat", name); err != nil {
		return nil, err
	}
	s, rest, err := f.route("stat", name)
	if err != nil {
		return nil, err
	}
	switch {
	case s == nil:
		return rootInfo{}, nil
	case rest == ".":
		return entryInfo(s), nil
	}
	info, err := s.StatContext(ctx, rest)
	return info, fixPath(err, name)
}

// ReadDir reads the named directory.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) { return f.ReadDirContext(nil, name) } //nolint:staticcheck // nil context is valid

// ReadDirContext reads the named directory, sorted by name. The root lists
// the servers found so far.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if err := f.check(ctx, "readdir", name); err != nil {
		return nil, err
	}
	s, rest, err := f.route("readdir", name)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return f.entries(), nil
	}
	ents, err := s.ReadDirContext(ctx, rest)
	return ents, fixPath(err, name)
}

// ReadFile reads the named file.
func (f *FS) ReadFile(name string) ([]byte, error) { return f.ReadFileContext(nil, name) } //nolint:staticcheck // nil context is valid

// ReadFileContext reads the named file.
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := f.check(ctx, "readfile", name); err != nil {
		return nil, err
	}
	s, rest, err := f.route("readfile", name)
	if err != nil {
		return nil, err
	}
	if s == nil || rest == "." {
		return nil, &fs.PathError{Op: "read", Path: name, Err: errIsDir}
	}
	b, err := s.ReadFileContext(ctx, rest)
	return b, fixPath(err, name)
}

// entries returns the root listing.
func (f *FS) entries() []fs.DirEntry {
	servers := f.b.tbl.sorted()
	out := make([]fs.DirEntry, len(servers))
	for i, s := range servers {
		out[i] = gofs.FileInfoToDirEntry(entryInfo(s))
	}
	return out
}

// rootInfo describes the root directory.
type rootInfo struct{}

func (rootInfo) Name() string       { return "." }
func (rootInfo) Size() int64        { return 0 }
func (rootInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o555 }
func (rootInfo) ModTime() time.Time { return time.Time{} }
func (rootInfo) IsDir() bool        { return true }
func (rootInfo) Sys() any           { return nil }

// serverEntry is the FileInfo of a server directory in the root. It is a
// fixed snapshot, so repeated Stat calls agree.
type serverEntry struct {
	name string
	info ServerInfo
}

var _ fs.IdentityInfo = serverEntry{}

func entryInfo(s *Server) serverEntry {
	return serverEntry{name: s.entry, info: s.Info()}
}

func (e serverEntry) Name() string       { return e.name }
func (serverEntry) Size() int64          { return 0 }
func (serverEntry) Mode() fs.FileMode    { return fs.ModeDir | 0o555 }
func (e serverEntry) ModTime() time.Time { return e.info.FirstSeen }
func (serverEntry) IsDir() bool          { return true }
func (e serverEntry) Sys() any           { c := e.info.clone(); return &c }
func (e serverEntry) FileID() string     { return e.info.Kind + ":" + e.info.ID }
func (e serverEntry) Version() string    { return strconv.FormatUint(e.info.Version, 10) }

// entryFile is the root of a server opened as a directory. Its Stat reports
// the neighbourhood entry, as Stat of the entry does.
type entryFile struct {
	fs.File
	info serverEntry
}

func (e *entryFile) Stat() (fs.FileInfo, error) { return e.info, nil }

// ReadDir lists the server's root directory; it makes entryFile an
// [fs.ReadDirFile].
func (e *entryFile) ReadDir(n int) ([]fs.DirEntry, error) {
	return e.File.ReadDirContext(nil, n) //nolint:staticcheck // a nil context is valid in this module
}

// rootDir is the open root directory: a snapshot of the listing.
type rootDir struct {
	fs      *FS
	entries []fs.DirEntry
	off     int
	closed  bool
}

func (d *rootDir) Stat() (fs.FileInfo, error) { return rootInfo{}, d.err("stat") }

func (d *rootDir) err(op string) error {
	if d.closed {
		return &fs.PathError{Op: op, Path: ".", Err: fs.ErrClosed}
	}
	return nil
}

func (d *rootDir) Read([]byte) (int, error) {
	if err := d.err("read"); err != nil {
		return 0, err
	}
	return 0, &fs.PathError{Op: "read", Path: ".", Err: errIsDir}
}

func (d *rootDir) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, &fs.PathError{Op: "read", Path: ".", Err: ctx.Err()}
	}
	return d.Read(p)
}

func (d *rootDir) ReadAt([]byte, int64) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: ".", Err: fs.ErrInvalid}
}

func (d *rootDir) ReadAtContext(_ context.Context, p []byte, off int64) (int, error) {
	return d.ReadAt(p, off)
}

func (d *rootDir) Seek(int64, int) (int64, error) {
	return 0, &fs.PathError{Op: "seek", Path: ".", Err: fs.ErrInvalid}
}

func (d *rootDir) SeekContext(_ context.Context, off int64, whence int) (int64, error) {
	return d.Seek(off, whence)
}

func (d *rootDir) Close() error {
	if err := d.err("close"); err != nil {
		return err
	}
	d.closed = true
	return nil
}

func (d *rootDir) ReadDir(n int) ([]fs.DirEntry, error) { return d.ReadDirContext(nil, n) } //nolint:staticcheck // nil context is valid

func (d *rootDir) ReadDirContext(ctx context.Context, n int) ([]fs.DirEntry, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, &fs.PathError{Op: "readdir", Path: ".", Err: ctx.Err()}
	}
	if err := d.err("readdir"); err != nil {
		return nil, err
	}
	rest := d.entries[d.off:]
	if n <= 0 {
		d.off = len(d.entries)
		return slices.Clone(rest), nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	n = min(n, len(rest))
	d.off += n
	return slices.Clone(rest[:n]), nil
}
