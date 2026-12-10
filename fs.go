package fs

import (
	"context"
	"fmt"
	"io"
	iofs "io/fs"
)

// FS is a read-only file system. It is a superset of io/fs.FS that also
// reports the kind of file system it is (for example "file", "memory",
// "union") and offers a context-aware variant of each operation.
//
// The plain Open method is OpenContext with a nil context. The dynamic type
// of the file it returns implements File. A nil context is valid in every
// Context method and means no cancellation and no deadline. When ctx is
// already done, a Context method does no work and returns a *PathError that
// wraps ctx.Err().
//
// Implementations should also provide Stat, ReadDir and ReadFile as the plain
// forms of StatContext, ReadDirContext and ReadFileContext, so that they
// satisfy StatFS, ReadDirFS and ReadFileFS.
type FS interface {
	iofs.FS
	// Type reports the kind of the file system, e.g. "file" or "memory".
	Type() string
	// OpenContext opens the named file or directory.
	OpenContext(ctx context.Context, name string) (File, error)
	// StatContext returns file info for the named file or directory.
	StatContext(ctx context.Context, name string) (FileInfo, error)
	// ReadDirContext reads the named directory, sorted by file name.
	ReadDirContext(ctx context.Context, name string) ([]DirEntry, error)
	// ReadFileContext reads the named file.
	ReadFileContext(ctx context.Context, name string) ([]byte, error)
}

// File is an open file or directory. It extends io/fs.File with Context
// variants of the read operations.
//
// Implementations in this module also provide the plain io forms: Read,
// ReadAt and Seek (io.Reader, io.ReaderAt, io.Seeker), each equal to its
// Context variant with a nil context, and ReadDir (io/fs.ReadDirFile) on
// directories. Use NewReader to bind a context to the io interfaces.
//
// ReadAtContext and SeekContext on a directory, and ReadDirContext on a
// regular file, return a *PathError that wraps ErrInvalid. ReadDirContext
// follows the io/fs.ReadDirFile rules for n.
type File interface {
	iofs.File
	// ReadContext reads up to len(p) bytes at the current offset.
	ReadContext(ctx context.Context, p []byte) (int, error)
	// ReadAtContext reads len(p) bytes at offset off, like io.ReaderAt.
	ReadAtContext(ctx context.Context, p []byte, off int64) (int, error)
	// SeekContext sets the offset for the next read, like io.Seeker.
	SeekContext(ctx context.Context, offset int64, whence int) (int64, error)
	// ReadDirContext reads directory entries, like io/fs.ReadDirFile.ReadDir.
	ReadDirContext(ctx context.Context, n int) ([]DirEntry, error)
}

// Re-exported io/fs types so callers rarely need to import io/fs.
type (
	// FileInfo is an alias for io/fs.FileInfo.
	FileInfo = iofs.FileInfo
	// DirEntry is an alias for io/fs.DirEntry.
	DirEntry = iofs.DirEntry
	// FileMode is an alias for io/fs.FileMode.
	FileMode = iofs.FileMode
	// PathError is an alias for io/fs.PathError.
	PathError = iofs.PathError
	// ReadDirFile is an alias for io/fs.ReadDirFile.
	ReadDirFile = iofs.ReadDirFile
	// ReadDirFS is an alias for io/fs.ReadDirFS.
	ReadDirFS = iofs.ReadDirFS
	// ReadFileFS is an alias for io/fs.ReadFileFS.
	ReadFileFS = iofs.ReadFileFS
	// StatFS is an alias for io/fs.StatFS.
	StatFS = iofs.StatFS
	// GlobFS is an alias for io/fs.GlobFS.
	GlobFS = iofs.GlobFS
	// SubFS is an alias for io/fs.SubFS.
	SubFS = iofs.SubFS
	// WalkDirFunc is an alias for io/fs.WalkDirFunc.
	WalkDirFunc = iofs.WalkDirFunc
)

// Re-exported io/fs errors.
var (
	ErrInvalid    = iofs.ErrInvalid
	ErrPermission = iofs.ErrPermission
	ErrExist      = iofs.ErrExist
	ErrNotExist   = iofs.ErrNotExist
	ErrClosed     = iofs.ErrClosed
	SkipDir       = iofs.SkipDir
	SkipAll       = iofs.SkipAll
)

// Errors shared by the protocol packages, so that a caller can test for them
// with [errors.Is] whatever the protocol. Both match [ErrInvalid].
var (
	// ErrChanged reports that a file changed on the server after it was
	// opened, so a read would mix two versions of it. Open it again to read
	// the new version.
	ErrChanged = fmt.Errorf("file changed since it was opened: %w", iofs.ErrInvalid)

	// ErrFileTooLarge reports a ReadFile of a file larger than the
	// protocol's MaxReadFile option.
	ErrFileTooLarge = fmt.Errorf("file exceeds MaxReadFile: %w", iofs.ErrInvalid)
)

// Re-exported io/fs file mode bits.
const (
	ModeDir        = iofs.ModeDir
	ModeAppend     = iofs.ModeAppend
	ModeExclusive  = iofs.ModeExclusive
	ModeTemporary  = iofs.ModeTemporary
	ModeSymlink    = iofs.ModeSymlink
	ModeDevice     = iofs.ModeDevice
	ModeNamedPipe  = iofs.ModeNamedPipe
	ModeSocket     = iofs.ModeSocket
	ModeSetuid     = iofs.ModeSetuid
	ModeSetgid     = iofs.ModeSetgid
	ModeCharDevice = iofs.ModeCharDevice
	ModeSticky     = iofs.ModeSticky
	ModeIrregular  = iofs.ModeIrregular
	ModeType       = iofs.ModeType
	ModePerm       = iofs.ModePerm
)

// Wrap adapts a plain io/fs.FS into an FS reporting the given kind.
// If f already implements FS it is returned unchanged.
//
// The Context methods of the result check ctx before they call f; they cannot
// interrupt a call that f has already started. The optional ReadFileFS,
// ReadDirFS and StatFS interfaces of f are used so io/fs helpers keep their
// fast paths. Files are wrapped to implement File: ReadAt and Seek use the
// io.ReaderAt and io.Seeker of the underlying file and fail with ErrInvalid
// when it has none.
func Wrap(kind string, f iofs.FS) FS {
	if ff, ok := f.(FS); ok {
		return ff
	}
	return &wrapped{kind: kind, fsys: f}
}

type wrapped struct {
	kind string
	fsys iofs.FS
}

var (
	_ FS         = (*wrapped)(nil)
	_ ReadFileFS = (*wrapped)(nil)
	_ ReadDirFS  = (*wrapped)(nil)
	_ StatFS     = (*wrapped)(nil)
	_ SubFS      = (*wrapped)(nil)
)

func (w *wrapped) Type() string { return w.kind }

func (w *wrapped) Open(name string) (iofs.File, error) { return openPlain(w, name) }

func (w *wrapped) OpenContext(ctx context.Context, name string) (File, error) {
	if err := checkCtx(ctx, "open", name); err != nil {
		return nil, err
	}
	f, err := w.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	return wrapFile(name, f)
}

func (w *wrapped) ReadFile(name string) ([]byte, error) { return w.ReadFileContext(noCtx, name) }

func (w *wrapped) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := checkCtx(ctx, "readfile", name); err != nil {
		return nil, err
	}
	return iofs.ReadFile(w.fsys, name)
}

func (w *wrapped) ReadDir(name string) ([]DirEntry, error) { return w.ReadDirContext(noCtx, name) }

func (w *wrapped) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", name); err != nil {
		return nil, err
	}
	return iofs.ReadDir(w.fsys, name)
}

func (w *wrapped) Stat(name string) (FileInfo, error) { return w.StatContext(noCtx, name) }

func (w *wrapped) StatContext(ctx context.Context, name string) (FileInfo, error) {
	if err := checkCtx(ctx, "stat", name); err != nil {
		return nil, err
	}
	return iofs.Stat(w.fsys, name)
}

// Sub returns a wrapped view of the subtree rooted at dir.
func (w *wrapped) Sub(dir string) (iofs.FS, error) {
	sub, err := iofs.Sub(w.fsys, dir)
	if err != nil {
		return nil, err
	}
	return &wrapped{kind: w.kind, fsys: sub}, nil
}

// openPlain is the plain Open of f: OpenContext with a nil context. It takes
// care not to return a typed nil File inside a non-nil iofs.File.
func openPlain(f FS, name string) (iofs.File, error) {
	file, err := f.OpenContext(noCtx, name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

// wrapFile makes f a File named name. A f that already is a File is returned
// as is. On error f is closed.
func wrapFile(name string, f iofs.File) (File, error) {
	if ff, ok := f.(File); ok {
		return ff, nil
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return wrapFileInfo(name, f, info), nil
}

// wrapFileInfo makes f, which is not a File and whose Stat is info, a File
// named name.
func wrapFileInfo(name string, f iofs.File, info FileInfo) File {
	if rd, ok := f.(iofs.ReadDirFile); ok && info.IsDir() {
		return &wrappedDir{dirNoSeek: dirNoSeek{name}, f: rd, path: name}
	}
	return &wrappedFile{notDir: notDir{name}, f: f, path: name}
}

// wrappedFile is a regular file of an io/fs.FS.
type wrappedFile struct {
	notDir
	f    iofs.File
	path string
}

func (f *wrappedFile) Stat() (FileInfo, error) { return f.f.Stat() }
func (f *wrappedFile) Close() error            { return f.f.Close() }

func (f *wrappedFile) Read(p []byte) (int, error) { return f.ReadContext(noCtx, p) }

func (f *wrappedFile) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := checkCtx(ctx, "read", f.path); err != nil {
		return 0, err
	}
	return f.f.Read(p)
}

func (f *wrappedFile) ReadAt(p []byte, off int64) (int, error) { return f.ReadAtContext(noCtx, p, off) }

func (f *wrappedFile) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if err := checkCtx(ctx, "read", f.path); err != nil {
		return 0, err
	}
	ra, ok := f.f.(io.ReaderAt)
	if !ok {
		return 0, invalid("read", f.path)
	}
	return ra.ReadAt(p, off)
}

func (f *wrappedFile) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(noCtx, offset, whence)
}

func (f *wrappedFile) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if err := checkCtx(ctx, "seek", f.path); err != nil {
		return 0, err
	}
	sk, ok := f.f.(io.Seeker)
	if !ok {
		return 0, invalid("seek", f.path)
	}
	return sk.Seek(offset, whence)
}

// wrappedDir is a directory of an io/fs.FS.
type wrappedDir struct {
	dirNoSeek
	f    iofs.ReadDirFile
	path string
}

func (d *wrappedDir) Stat() (FileInfo, error) { return d.f.Stat() }
func (d *wrappedDir) Close() error            { return d.f.Close() }

func (d *wrappedDir) Read(p []byte) (int, error) { return d.ReadContext(noCtx, p) }

func (d *wrappedDir) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := checkCtx(ctx, "read", d.path); err != nil {
		return 0, err
	}
	return d.f.Read(p)
}

func (d *wrappedDir) ReadDir(n int) ([]DirEntry, error) { return d.ReadDirContext(noCtx, n) }

func (d *wrappedDir) ReadDirContext(ctx context.Context, n int) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", d.path); err != nil {
		return nil, err
	}
	return d.f.ReadDir(n)
}
