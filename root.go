package fs

import (
	"context"
	iofs "io/fs"
	"os"
)

// Root is a read-only directory-confined file system backed by an os.Root.
// Unlike DirFS, names (and symlinks) can never resolve outside the root
// directory. A Root should be closed with Close when no longer needed.
type Root struct {
	root *os.Root
	w    *wrapped // adapts root.FS() to the Context methods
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

// Type reports "file".
func (r *Root) Type() string { return "file" }

// Name returns the directory the Root was opened with.
func (r *Root) Name() string { return r.root.Name() }

// Close closes the Root. Files already opened remain usable.
func (r *Root) Close() error { return r.root.Close() }

// Open opens the named file. name must be a valid io/fs path.
func (r *Root) Open(name string) (iofs.File, error) { return openPlain(r, name) }

// OpenContext is like Open but returns a File and honours ctx.
// A cancelled ctx stops the call before it starts; it cannot interrupt a
// system call.
func (r *Root) OpenContext(ctx context.Context, name string) (File, error) {
	return r.w.OpenContext(ctx, name)
}

// ReadFile reads the named file.
func (r *Root) ReadFile(name string) ([]byte, error) { return r.w.ReadFileContext(noCtx, name) }

// ReadFileContext is like ReadFile but honours ctx before it starts.
func (r *Root) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	return r.w.ReadFileContext(ctx, name)
}

// ReadDir reads the named directory, sorted by file name.
func (r *Root) ReadDir(name string) ([]DirEntry, error) { return r.w.ReadDirContext(noCtx, name) }

// ReadDirContext is like ReadDir but honours ctx before it starts.
func (r *Root) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	return r.w.ReadDirContext(ctx, name)
}

// Stat returns file info for name, following symlinks inside the root.
func (r *Root) Stat(name string) (FileInfo, error) { return r.w.StatContext(noCtx, name) }

// StatContext is like Stat but honours ctx before it starts.
func (r *Root) StatContext(ctx context.Context, name string) (FileInfo, error) {
	return r.w.StatContext(ctx, name)
}

// Lstat returns file info for name without following a final symlink.
func (r *Root) Lstat(name string) (FileInfo, error) { return r.root.Lstat(name) }

// Readlink returns the destination of the named symbolic link.
func (r *Root) Readlink(name string) (string, error) { return r.root.Readlink(name) }

// OpenRoot opens the named directory as a new Root confined to it.
func (r *Root) OpenRoot(name string) (*Root, error) {
	sub, err := r.root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	return newRoot(sub), nil
}

// Sub returns a Root confined to the named directory. The returned FS is a
// *Root that the caller may Close independently.
func (r *Root) Sub(dir string) (iofs.FS, error) {
	if !iofs.ValidPath(dir) {
		return nil, &PathError{Op: "sub", Path: dir, Err: ErrInvalid}
	}
	sub, err := r.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return sub, nil
}

// DirFS returns a read-only FS rooted at dir with Type "file".
//
// Unlike OpenRoot it is not confined: symbolic links inside dir may point
// outside it and will be followed. Use OpenRoot for untrusted trees.
func DirFS(dir string) FS { return Wrap("file", os.DirFS(dir)) }
