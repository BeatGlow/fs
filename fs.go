package fs

import (
	iofs "io/fs"
)

// FS is a read-only file system. It is a superset of io/fs.FS that also
// reports the kind of file system it is (for example "file", "memory",
// "union").
type FS interface {
	iofs.FS
	// Type reports the kind of the file system, e.g. "file" or "memory".
	Type() string
}

// Re-exported io/fs types so callers rarely need to import io/fs.
type (
	// File is an alias for io/fs.File.
	File = iofs.File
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
// The optional ReadFileFS, ReadDirFS and StatFS interfaces of f are
// forwarded so io/fs helpers keep their fast paths.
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

func (w *wrapped) Type() string { return w.kind }

func (w *wrapped) Open(name string) (File, error) { return w.fsys.Open(name) }

func (w *wrapped) ReadFile(name string) ([]byte, error) { return iofs.ReadFile(w.fsys, name) }

func (w *wrapped) ReadDir(name string) ([]DirEntry, error) { return iofs.ReadDir(w.fsys, name) }

func (w *wrapped) Stat(name string) (FileInfo, error) { return iofs.Stat(w.fsys, name) }
