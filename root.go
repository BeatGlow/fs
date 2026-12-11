package fs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
)

// Root is a read-only directory-confined file system backed by an [os.Root].
// Unlike [DirFS], names (and symlinks) can never resolve outside the root
// directory. A Root should be closed with Close when no longer needed.
type Root struct {
	root   *os.Root
	prefix string   // "" for a root, else the slash-separated directory a Sub view starts at
	view   bool     // a Sub view shares root with its parent; Close does nothing
	w      *wrapped // adapts root.FS() (below prefix) to the Context methods
}

var (
	_ FS         = (*Root)(nil)
	_ ReadFileFS = (*Root)(nil)
	_ ReadDirFS  = (*Root)(nil)
	_ StatFS     = (*Root)(nil)
	_ SubFS      = (*Root)(nil)
)

// OpenRoot opens dir as a confined, read-only file system.
func OpenRoot(dir string) (*Root, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return newRoot(r), nil
}

func newRoot(r *os.Root) *Root {
	return &Root{root: r, w: &wrapped{kind: "file", fsys: r.FS()}}
}

// full maps name, relative to r, to a name relative to r.root.
func (r *Root) full(name string) string {
	if r.prefix == "" {
		return name
	}
	if name == "." {
		return r.prefix
	}
	return r.prefix + "/" + name
}

// fixErr rewrites the path of a [*PathError] from r.root's name back to name.
func (r *Root) fixErr(err error, name string) error {
	var pe *PathError
	if errors.As(err, &pe) && r.prefix != "" {
		return &PathError{Op: pe.Op, Path: name, Err: pe.Err}
	}
	return err
}

// Type reports "file".
func (r *Root) Type() string { return "file" }

// Name returns the directory the Root was opened with.
func (r *Root) Name() string {
	if r.prefix == "" {
		return r.root.Name()
	}
	return filepath.Join(r.root.Name(), filepath.FromSlash(r.prefix))
}

// Close closes the Root. Files already opened remain usable. Closing a view
// returned by [Root.Sub] does nothing: it shares the descriptor of its parent.
func (r *Root) Close() error {
	if r.view {
		return nil
	}
	return r.root.Close()
}

// Open opens the named file. name must be a valid [io/fs] path.
func (r *Root) Open(name string) (fs.File, error) { return openPlain(r, name) }

// OpenContext is like [Root.Open] but returns a [File] and honours ctx.
// A cancelled ctx stops the call before it starts; it cannot interrupt a
// system call. Names that resolve to a named pipe, socket or device are
// rejected with [ErrInvalid] so that opening them cannot block.
func (r *Root) OpenContext(ctx context.Context, name string) (File, error) {
	f, info, err := r.openOS(ctx, name)
	if err != nil {
		return nil, err
	}
	// f is an *os.File, which is not a File; reuse info instead of a second fstat.
	return wrapFileInfo(name, f, info), nil
}

// openOS opens name as [Root.OpenContext] does and returns the underlying file
// with its [FileInfo].
func (r *Root) openOS(ctx context.Context, name string) (*os.File, FileInfo, error) {
	if err := checkCtx(ctx, "open", name); err != nil {
		return nil, nil, err
	}
	if !fs.ValidPath(name) {
		return nil, nil, invalid("open", name)
	}
	f, err := r.root.OpenFile(r.full(name), openFlags, 0)
	if err != nil {
		return nil, nil, r.fixErr(err, name)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, r.fixErr(err, name)
	}
	if m := info.Mode(); !m.IsRegular() && !m.IsDir() {
		_ = f.Close()
		return nil, nil, invalid("open", name)
	}
	return f, info, nil
}

// ReadFile reads the named file.
func (r *Root) ReadFile(name string) ([]byte, error) { return r.ReadFileContext(noCtx, name) }

// ReadFileContext is like [Root.ReadFile] but honours ctx before it starts.
func (r *Root) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := checkCtx(ctx, "readfile", name); err != nil {
		return nil, err
	}
	f, info, err := r.openOS(ctx, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// Size the buffer from the file so a regular file is read without
	// regrowing; one spare byte lets the EOF read land without a grow.
	b := make([]byte, 0, min(max(info.Size(), 0), 1<<30)+1)
	for {
		n, err := f.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		if err == io.EOF { //nolint:errorlint // io.EOF is returned bare, as io.ReadAll compares it
			return b, nil
		}
		if err != nil {
			return nil, &PathError{Op: "read", Path: name, Err: err}
		}
		if len(b) == cap(b) {
			b = append(b, 0)[:len(b)]
		}
	}
}

// ReadDir reads the named directory, sorted by file name.
func (r *Root) ReadDir(name string) ([]DirEntry, error) { return r.w.ReadDirContext(noCtx, name) }

// ReadDirContext is like [Root.ReadDir] but honours ctx before it starts.
func (r *Root) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	return r.w.ReadDirContext(ctx, name)
}

// Stat returns file info for name, following symlinks inside the root.
func (r *Root) Stat(name string) (FileInfo, error) { return r.w.StatContext(noCtx, name) }

// StatContext is like [Root.Stat] but honours ctx before it starts.
func (r *Root) StatContext(ctx context.Context, name string) (FileInfo, error) {
	return r.w.StatContext(ctx, name)
}

// Lstat returns file info for name without following a final symlink.
func (r *Root) Lstat(name string) (FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, invalid("lstat", name)
	}
	info, err := r.root.Lstat(r.full(name))
	return info, r.fixErr(err, name)
}

// Readlink returns the destination of the named symbolic link.
func (r *Root) Readlink(name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", invalid("readlink", name)
	}
	dest, err := r.root.Readlink(r.full(name))
	return dest, r.fixErr(err, name)
}

// OpenRoot opens the named directory as a new Root with its own descriptor,
// confined to it. The caller must [Root.Close] it.
func (r *Root) OpenRoot(name string) (*Root, error) {
	if !fs.ValidPath(name) {
		return nil, invalid("openroot", name)
	}
	sub, err := r.root.OpenRoot(r.full(name))
	if err != nil {
		return nil, r.fixErr(err, name)
	}
	return newRoot(sub), nil
}

// Sub returns a *Root confined to the named directory. It shares the descriptor
// of r, so it costs no file descriptor; closing it does nothing and it stays
// usable until r is closed. Use [Root.OpenRoot] for an independent Root.
func (r *Root) Sub(dir string) (fs.FS, error) {
	if !fs.ValidPath(dir) {
		return nil, &PathError{Op: "sub", Path: dir, Err: ErrInvalid}
	}
	if dir == "." {
		return r, nil
	}
	info, err := r.Stat(dir)
	if err != nil {
		return nil, &PathError{Op: "sub", Path: dir, Err: errorsCause(err)}
	}
	if !info.IsDir() {
		return nil, &PathError{Op: "sub", Path: dir, Err: errNotDir}
	}
	prefix := path.Join(r.prefix, dir)
	sub, err := fs.Sub(r.root.FS(), prefix)
	if err != nil {
		return nil, err
	}
	return &Root{root: r.root, prefix: prefix, view: true, w: &wrapped{kind: "file", fsys: sub}}, nil
}

func errorsCause(err error) error {
	var pe *PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// DirFS returns a read-only FS rooted at dir with Type "file".
//
// Unlike OpenRoot it is not confined: symbolic links inside dir may point
// outside it and will be followed. Use OpenRoot for untrusted trees.
func DirFS(dir string) FS { return Wrap("file", os.DirFS(dir)) }
