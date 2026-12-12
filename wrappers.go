package fs

import (
	"context"
	"io/fs"
	"path"
)

// Sub returns an FS for the subtree of f rooted at dir. If f has its own Sub
// method it is used and the Type of f is preserved. Otherwise the result maps
// names under dir to f and passes each context through.
func Sub(f FS, dir string) (FS, error) {
	if !fs.ValidPath(dir) {
		return nil, &PathError{Op: "sub", Path: dir, Err: ErrInvalid}
	}
	if sf, ok := f.(SubFS); ok {
		sub, err := sf.Sub(dir)
		if err != nil {
			return nil, err
		}
		return Wrap(f.Type(), sub), nil
	}
	if dir == "." {
		return f, nil
	}
	return &subFS{parent: f, dir: dir}, nil
}

// subFS is the generic Sub of an FS that has no Sub method.
type subFS struct {
	parent FS
	dir    string
}

var (
	_ FS         = (*subFS)(nil)
	_ ReadFileFS = (*subFS)(nil)
	_ ReadDirFS  = (*subFS)(nil)
	_ StatFS     = (*subFS)(nil)
)

func (s *subFS) Type() string { return s.parent.Type() }

func (s *subFS) full(op, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", invalid(op, name)
	}
	if name == "." {
		return s.dir, nil
	}
	return s.dir + "/" + name, nil
}

// fixPath rewrites err's path from the parent's name for the file back to name.
// Only a bare [*PathError] is rewritten; wrapped errors are returned unchanged.
func (s *subFS) fixPath(err error, name string) error {
	if pe, ok := err.(*PathError); ok { //nolint:errorlint // exact type on purpose
		return &PathError{Op: pe.Op, Path: name, Err: pe.Err}
	}
	return err
}

func (s *subFS) Open(name string) (fs.File, error) { return openPlain(s, name) }

func (s *subFS) OpenContext(ctx context.Context, name string) (File, error) {
	full, err := s.full("open", name)
	if err != nil {
		return nil, err
	}
	f, err := s.parent.OpenContext(ctx, full)
	return f, s.fixPath(err, name)
}

func (s *subFS) Stat(name string) (FileInfo, error) { return s.StatContext(noCtx, name) }

func (s *subFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	full, err := s.full("stat", name)
	if err != nil {
		return nil, err
	}
	fi, err := s.parent.StatContext(ctx, full)
	return fi, s.fixPath(err, name)
}

func (s *subFS) ReadDir(name string) ([]DirEntry, error) { return s.ReadDirContext(noCtx, name) }

func (s *subFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	full, err := s.full("readdir", name)
	if err != nil {
		return nil, err
	}
	des, err := s.parent.ReadDirContext(ctx, full)
	return des, s.fixPath(err, name)
}

func (s *subFS) ReadFile(name string) ([]byte, error) { return s.ReadFileContext(noCtx, name) }

func (s *subFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	full, err := s.full("readfile", name)
	if err != nil {
		return nil, err
	}
	b, err := s.parent.ReadFileContext(ctx, full)
	return b, s.fixPath(err, name)
}

// ReadFile reads the named file from f. See [io/fs.ReadFile].
func ReadFile(f FS, name string) ([]byte, error) { return f.ReadFileContext(noCtx, name) }

// ReadDir reads the named directory from f. See [io/fs.ReadDir].
func ReadDir(f FS, name string) ([]DirEntry, error) { return f.ReadDirContext(noCtx, name) }

// Stat returns file info for name in f. See [io/fs.Stat].
func Stat(f FS, name string) (FileInfo, error) { return f.StatContext(noCtx, name) }

// Glob returns the names of all files in f matching pattern. See [io/fs.Glob].
func Glob(f FS, pattern string) ([]string, error) { return fs.Glob(f, pattern) }

// WalkDir walks the file tree rooted at root in f. It is [WalkDirContext] with
// a nil context. See [io/fs.WalkDir].
func WalkDir(f FS, root string, fn WalkDirFunc) error { return WalkDirContext(noCtx, f, root, fn) }

// WalkDirContext walks the file tree rooted at root in f like [io/fs.WalkDir],
// calling fn for each file and directory in lexical order, and passes ctx to
// every StatContext and ReadDirContext call. A nil ctx means no cancellation.
//
// ctx is checked before each call to fn and each directory read. Once it is
// done the walk stops and returns a [*PathError] that wraps ctx.Err(), whatever
// fn would return; fn is not called with the cancellation error. fn, [SkipDir]
// and [SkipAll] otherwise work as in [io/fs.WalkDir].
func WalkDirContext(ctx context.Context, f FS, root string, fn WalkDirFunc) error {
	if err := checkCtx(ctx, "walk", root); err != nil {
		return err
	}
	info, err := f.StatContext(ctx, root)
	if err != nil {
		if cerr := checkCtx(ctx, "walk", root); cerr != nil {
			return cerr
		}
		err = fn(root, nil, err)
	} else {
		err = walkDir(ctx, f, root, FileInfoToDirEntry(info), fn)
	}
	if err == SkipDir || err == SkipAll { //nolint:errorlint // sentinels returned by fn, as in io/fs
		return nil
	}
	return err
}

// walkDir visits name, whose entry is d, and the tree below it.
func walkDir(ctx context.Context, f FS, name string, d DirEntry, fn WalkDirFunc) error {
	if err := checkCtx(ctx, "walk", name); err != nil {
		return err
	}
	if err := fn(name, d, nil); err != nil || !d.IsDir() {
		if err == SkipDir && d.IsDir() { //nolint:errorlint // sentinel returned by fn, as in io/fs
			err = nil
		}
		return err
	}
	if err := checkCtx(ctx, "walk", name); err != nil {
		return err
	}
	entries, err := f.ReadDirContext(ctx, name)
	if err != nil {
		if cerr := checkCtx(ctx, "walk", name); cerr != nil {
			return cerr
		}
		// Second call for the directory, to report the error.
		if err = fn(name, d, err); err != nil {
			if err == SkipDir && d.IsDir() { //nolint:errorlint // sentinel returned by fn, as in io/fs
				err = nil
			}
			return err
		}
	}
	for _, e := range entries {
		if err := walkDir(ctx, f, path.Join(name, e.Name()), e, fn); err != nil {
			if err == SkipDir { //nolint:errorlint // sentinel returned by fn, as in io/fs
				break
			}
			return err
		}
	}
	return nil
}

// infoContexter is implemented by directory entries whose Info may make a
// request, such as http entries under Options.StatMissing.
type infoContexter interface {
	InfoContext(ctx context.Context) (FileInfo, error)
}

// EntryInfoContext returns the file info of d, like d.Info, under ctx. If d
// has a method InfoContext(ctx [context.Context]) ([FileInfo], error) it is
// called with ctx; otherwise d.Info is, which cannot be interrupted once it
// starts. A nil ctx means no cancellation. When ctx is already done it does
// no work and returns a [*PathError] that wraps ctx.Err().
//
// Most entries in this module answer Info from the directory listing without
// a request. Use EntryInfoContext in walks that should stay cancellable on
// every file system.
func EntryInfoContext(ctx context.Context, d DirEntry) (FileInfo, error) {
	if err := checkCtx(ctx, "info", d.Name()); err != nil {
		return nil, err
	}
	if ic, ok := d.(infoContexter); ok {
		return ic.InfoContext(ctx)
	}
	return d.Info()
}

// ValidPath reports whether name is a valid [io/fs] path.
func ValidPath(name string) bool { return fs.ValidPath(name) }

// FileInfoToDirEntry returns a [DirEntry] that returns information from info.
func FileInfoToDirEntry(info FileInfo) DirEntry { return fs.FileInfoToDirEntry(info) }

// FormatFileInfo returns a formatted version of info for human readability.
func FormatFileInfo(info FileInfo) string { return fs.FormatFileInfo(info) }

// FormatDirEntry returns a formatted version of dir for human readability.
func FormatDirEntry(dir DirEntry) string { return fs.FormatDirEntry(dir) }

// Ping pings the parent file system: a view shares its connection. It
// returns an error matching [errors.ErrUnsupported] when the parent is not a
// [Pinger].
func (s *subFS) Ping(ctx context.Context) error { return Ping(ctx, s.parent) }
