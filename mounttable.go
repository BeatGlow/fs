package fs

import (
	"context"
	"io/fs"
	"slices"
	"sync"
	"sync/atomic"
)

// MountTable is an FS whose mount points can change while it is in use.
//
// Routing, synthesized directories and listings are those of [Mount]: the
// mount with the longest matching path serves a name, directories on the way
// to a mount point are synthesized, and a mount point always lists as a
// directory. The type is the base file system's type.
//
// A MountTable is safe for concurrent use. [MountTable.Attach] and
// [MountTable.Detach] may run while other goroutines Open, Stat, ReadDir or
// read. Each lookup works on the table as it was when the lookup started, and
// no lock is held during I/O.
//
// The table never closes a file system. The caller owns every FS it attaches
// and closes it when done. Files and directories already open keep working
// after the mount behind them is detached or replaced; a directory already
// open keeps listing the table as it was when opened.
//
// After Detach returns, new opens under the detached path fail with
// [ErrNotExist], as for a path that was never mounted, unless the base file
// system holds that path, in which case the base serves it.
//
// Create a MountTable with [NewMountTable]. The zero value is not usable.
type MountTable struct {
	mu   sync.Mutex              // serializes Attach and Detach; readers never take it
	snap atomic.Pointer[mountFS] // current table; a published mountFS is never modified
}

var (
	_ FS          = (*MountTable)(nil)
	_ ReadDirFS   = (*MountTable)(nil)
	_ ReadFileFS  = (*MountTable)(nil)
	_ StatFS      = (*MountTable)(nil)
	_ SubFS       = (*MountTable)(nil)
	_ TypedStatFS = (*MountTable)(nil)
)

// NewMountTable returns a MountTable that serves base until something is
// attached. The table reports base.Type().
//
// If base was produced by [Mount], the table starts with its mount points, as
// [Mount] does when chained.
//
// NewMountTable panics if base is nil.
func NewMountTable(base FS) *MountTable {
	if base == nil {
		panic("fs: NewMountTable: nil file system")
	}
	var m *mountFS
	if mb, ok := base.(*mountFS); ok {
		m = newMountFS(mb.typ, mb.base, slices.Clone(mb.mounts))
	} else {
		m = newMountFS(base.Type(), base, nil)
	}
	t := &MountTable{}
	t.snap.Store(m)
	return t
}

// Attach mounts f at path. Names equal to path or below it are then served by
// f, as with [Mount]. Lookups that start after Attach returns see the new
// mount; open files and directories are not affected.
//
// The root cannot be mounted: the table's base serves ".". To replace a mount,
// call [MountTable.Detach] first, which also hands the old file system back so
// the caller can close it.
//
// Attach returns a [*PathError] wrapping [ErrInvalid] if path does not satisfy
// [io/fs.ValidPath], is ".", or f is nil, and one wrapping [ErrExist] if a file
// system is already mounted at path. It does not panic.
func (t *MountTable) Attach(path string, f FS) error {
	if !fs.ValidPath(path) || path == "." || f == nil {
		return &PathError{Op: "attach", Path: path, Err: ErrInvalid}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.snap.Load()
	if _, _, mounted := withoutMount(cur.mounts, path); mounted {
		return &PathError{Op: "attach", Path: path, Err: ErrExist}
	}
	t.snap.Store(newMountFS(cur.typ, cur.base, withMount(cur.mounts, mountPoint{path: path, fs: f})))
	return nil
}

// Detach removes the mount at path and returns the file system that was
// mounted there.
//
// Detach only removes the path from the table. Files already open through the
// mount keep working until they are closed, and directories already open keep
// listing the table as it was when they were opened. Lookups that start after
// Detach returns no longer see the mount. Detach does not close the returned
// file system. The caller that attached it closes it once its open files are
// done. If the caller closes it earlier, files still open from it fail with
// [ErrClosed], or whatever that source returns, as they would without the
// table; the table passes those errors through unchanged.
//
// After Detach returns, new opens under path fail with [ErrNotExist], as for a
// path that was never mounted, unless the base file system holds that path, in
// which case the base serves it.
//
// Detach returns a [*PathError] wrapping [ErrInvalid] if path does not satisfy
// [io/fs.ValidPath], and one wrapping [ErrNotExist] if nothing is mounted at
// path. Mounts below path are not affected.
func (t *MountTable) Detach(path string) (FS, error) {
	if !fs.ValidPath(path) {
		return nil, &PathError{Op: "detach", Path: path, Err: ErrInvalid}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.snap.Load()
	mounts, removed, ok := withoutMount(cur.mounts, path)
	if !ok {
		return nil, &PathError{Op: "detach", Path: path, Err: ErrNotExist}
	}
	t.snap.Store(newMountFS(cur.typ, cur.base, mounts))
	return removed, nil
}

// Type reports the type of the base file system.
func (t *MountTable) Type() string { return t.snap.Load().Type() }

// Open opens the named file. See [MountTable.OpenContext].
func (t *MountTable) Open(name string) (fs.File, error) { return openPlain(t, name) }

// OpenContext is like Open but returns a [File] and passes ctx to the file
// system that serves name. Routing is that of [Mount], on the table as it is
// when the call starts. A directory it returns keeps listing that table.
func (t *MountTable) OpenContext(ctx context.Context, name string) (File, error) {
	return t.snap.Load().OpenContext(ctx, name)
}

// Stat returns the [FileInfo] for the named file. See [MountTable.StatContext].
func (t *MountTable) Stat(name string) (FileInfo, error) { return t.StatContext(noCtx, name) }

// StatContext is like Stat but passes ctx to the file system that serves name.
// Routing is that of [Mount], on the table as it is when the call starts.
func (t *MountTable) StatContext(ctx context.Context, name string) (FileInfo, error) {
	return t.snap.Load().StatContext(ctx, name)
}

// StatTyped is like Stat but also reports the type of the file system that
// serves name, as [Mount] does. See [MountTable.StatTypedContext].
func (t *MountTable) StatTyped(name string) (TypedFileInfo, error) {
	return t.StatTypedContext(noCtx, name)
}

// StatTypedContext is like StatTyped but passes ctx to the file systems that
// serve name, on the table as it is when the call starts.
func (t *MountTable) StatTypedContext(ctx context.Context, name string) (TypedFileInfo, error) {
	return t.snap.Load().StatTypedContext(ctx, name)
}

// ReadFile reads the named file. See [MountTable.ReadFileContext].
func (t *MountTable) ReadFile(name string) ([]byte, error) { return t.ReadFileContext(noCtx, name) }

// ReadFileContext is like ReadFile but passes ctx to the file system that
// serves name, on the table as it is when the call starts.
func (t *MountTable) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	return t.snap.Load().ReadFileContext(ctx, name)
}

// ReadDir reads the named directory, sorted by file name. See
// [MountTable.ReadDirContext].
func (t *MountTable) ReadDir(name string) ([]DirEntry, error) { return t.ReadDirContext(noCtx, name) }

// ReadDirContext is like ReadDir but passes ctx to the file systems involved.
// The listing is that of [Mount], on the table as it is when the call starts.
func (t *MountTable) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	return t.snap.Load().ReadDirContext(ctx, name)
}

// Sub returns an FS rooted at dir. The result is a live view of the table: it
// follows later [MountTable.Attach] and [MountTable.Detach] calls, so a mount
// attached below dir after Sub returned is visible through it. Sub(".")
// returns t itself.
//
// Sub returns a [*PathError] wrapping [ErrInvalid] if dir does not satisfy
// [io/fs.ValidPath]. It does not check that dir exists.
func (t *MountTable) Sub(dir string) (fs.FS, error) {
	if !fs.ValidPath(dir) {
		return nil, invalid("sub", dir)
	}
	if dir == "." {
		return t, nil
	}
	return &subFS{parent: t, dir: dir}, nil
}
