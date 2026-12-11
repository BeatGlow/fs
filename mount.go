package fs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// mountPoint associates a path in the mount tree with the file system
// served there.
type mountPoint struct {
	path string
	fs   FS
}

// mountFS is the FS returned by [Mount]. Chained mounts are flattened into a
// single table so that longest-prefix routing works across all of them.
type mountFS struct {
	typ    string
	base   FS
	mounts []mountPoint // sorted by path, unique

	// Lookup tables derived from mounts by newMountFS and never modified, so
	// that routing needs no scan, string concatenation or allocation.
	index map[string]int      // mount path -> position in mounts
	kids  map[string][]string // directory -> sorted names of entries leading to mount points
}

// newMountFS returns a mountFS for the sorted, unique mounts and builds its
// lookup tables.
func newMountFS(typ string, base FS, mounts []mountPoint) *mountFS {
	m := &mountFS{typ: typ, base: base, mounts: mounts}
	m.index = make(map[string]int, len(mounts))
	m.kids = make(map[string][]string)
	for i, mp := range mounts {
		m.index[mp.path] = i
		if mp.path == "." {
			continue
		}
		// Every ancestor directory of the mount point (including the root)
		// lists the next path element as a child.
		dir, rest := ".", mp.path
		for {
			comp, tail, more := strings.Cut(rest, "/")
			m.kids[dir] = append(m.kids[dir], comp)
			if !more {
				break
			}
			dir, rest = joinName(dir, comp), tail
		}
	}
	for d, names := range m.kids {
		slices.Sort(names)
		m.kids[d] = slices.Compact(names)
	}
	return m
}

var (
	_ FS          = (*mountFS)(nil)
	_ ReadDirFS   = (*mountFS)(nil)
	_ ReadFileFS  = (*mountFS)(nil)
	_ StatFS      = (*mountFS)(nil)
	_ SubFS       = (*mountFS)(nil)
	_ TypedStatFS = (*mountFS)(nil)
	_ File        = (*mountDir)(nil)
	_ ReadDirFile = (*mountDir)(nil)
)

// Mount returns an FS in which other is attached to base at path.
//
// The returned FS reports base.Type(). Names equal to path or below it are
// served by other, with path stripped; everything else is served by base.
// Mounting at "." replaces the root entirely. Mounting at the same path twice
// keeps the later mount.
//
// If base was itself produced by Mount the mount tables are merged, so the
// mount with the longest matching path serves a given name. Directories on the
// way to a mount point that base does not contain are synthesized (mode
// ModeDir|0o555, zero modification time). Listing a directory that contains a
// mount point includes the mount, shadowing any base entry of the same name,
// and a mount point always appears as a directory even if base holds a regular
// file there.
//
// Mount panics if path does not satisfy [io/fs.ValidPath] or if base or other
// is nil.
func Mount(base FS, path string, other FS) FS {
	if !fs.ValidPath(path) {
		panic(fmt.Sprintf("fs: Mount: invalid mount path %q", path))
	}
	if base == nil || other == nil {
		panic("fs: Mount: nil file system")
	}
	typ := base.Type()
	var mounts []mountPoint
	if mb, ok := base.(*mountFS); ok {
		typ, base = mb.typ, mb.base
		mounts = slices.Clone(mb.mounts)
	}
	mounts = withMount(mounts, mountPoint{path: path, fs: other})
	return newMountFS(typ, base, mounts)
}

// withMount returns a copy of mounts, which must be sorted by path, with mp
// added or, when a mount at the same path exists, replacing it. It never
// modifies mounts.
func withMount(mounts []mountPoint, mp mountPoint) []mountPoint {
	mounts = slices.Clone(mounts)
	i, found := slices.BinarySearchFunc(mounts, mp.path, compareMountPath)
	if found {
		mounts[i] = mp
		return mounts
	}
	return slices.Insert(mounts, i, mp)
}

// withoutMount returns a copy of mounts, which must be sorted by path, without
// the mount at p, and the file system that was mounted there. It reports false
// when p is not mounted. It never modifies mounts.
func withoutMount(mounts []mountPoint, p string) (rest []mountPoint, removed FS, ok bool) {
	i, found := slices.BinarySearchFunc(mounts, p, compareMountPath)
	if !found {
		return mounts, nil, false
	}
	return slices.Delete(slices.Clone(mounts), i, i+1), mounts[i].fs, true
}

func compareMountPath(e mountPoint, p string) int { return strings.Compare(e.path, p) }

// Type reports the type of the base file system.
func (m *mountFS) Type() string { return m.typ }

// route finds the mount with the longest path covering name and returns its
// file system and the name relative to it. It tries name and then each of its
// parent directories against the index, longest first, and last the mount at
// ".", which covers every name.
func (m *mountFS) route(name string) (target FS, rel string, ok bool) {
	p := name
	for {
		if i, found := m.index[p]; found {
			target = m.mounts[i].fs
			rel = "." // p == name, including name == "."
			if p != name {
				rel = name[len(p)+1:]
			}
			return target, rel, true
		}
		j := strings.LastIndexByte(p, '/')
		if j < 0 {
			break
		}
		p = p[:j]
	}
	if p != "." {
		if i, found := m.index["."]; found {
			return m.mounts[i].fs, name, true
		}
	}
	return nil, "", false
}

// childNames lists, sorted, the names of the entries of directory name that
// lead to mount points. The result is shared and must not be modified.
func (m *mountFS) childNames(name string) []string { return m.kids[name] }

func joinName(dir, elem string) string {
	if dir == "." {
		return elem
	}
	return dir + "/" + elem
}

// fixErr rewrites the path of a [*PathError] to the name the caller used. Any
// other error, including one that wraps a [*PathError], is returned unchanged
// so that outer error types and their methods survive.
func fixErr(err error, name string) error {
	if pe, ok := err.(*PathError); ok { //nolint:errorlint // exact type on purpose, see above
		return &PathError{Op: pe.Op, Path: name, Err: pe.Err}
	}
	return err
}

func invalid(op, name string) error {
	return &PathError{Op: op, Path: name, Err: ErrInvalid}
}

// Open opens the named file.
func (m *mountFS) Open(name string) (fs.File, error) { return openPlain(m, name) }

// OpenContext is like Open but returns a [File] and passes ctx to the file
// system that serves name.
func (m *mountFS) OpenContext(ctx context.Context, name string) (File, error) {
	if err := checkCtx(ctx, "open", name); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) {
		return nil, invalid("open", name)
	}
	target, rel, ok := m.route(name)
	var (
		f   File
		err error
	)
	if ok {
		f, err = target.OpenContext(ctx, rel)
	} else {
		f, err = m.base.OpenContext(ctx, name)
	}
	children := m.childNames(name)
	if len(children) == 0 {
		if err != nil {
			return nil, fixErr(err, name)
		}
		if ok && rel == "." && name != "." {
			if isDirFile(f) {
				return &mountDir{dirNoSeek: dirNoSeek{name}, m: m, name: name, under: f}, nil
			}
		}
		return f, nil
	}
	// name is an ancestor of a mount point, so it is a directory no matter
	// what the underlying file system says.
	if err != nil {
		if !errors.Is(err, ErrNotExist) {
			return nil, fixErr(err, name)
		}
		f = nil
	}
	if f != nil {
		if !isDirFile(f) {
			_ = f.Close()
			f = nil
		}
	}
	return &mountDir{dirNoSeek: dirNoSeek{name}, m: m, name: name, under: f, children: children}, nil
}

// isDirFile reports whether f is a directory.
func isDirFile(f File) bool {
	info, err := f.Stat()
	return err == nil && info.IsDir()
}

// Stat returns the [FileInfo] for the named file.
func (m *mountFS) Stat(name string) (FileInfo, error) { return m.StatContext(noCtx, name) }

// StatContext is like Stat but passes ctx to the file system that serves name.
func (m *mountFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	if err := checkCtx(ctx, "stat", name); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) {
		return nil, invalid("stat", name)
	}
	if len(m.childNames(name)) > 0 {
		f, err := m.OpenContext(ctx, name)
		if err != nil {
			return nil, err
		}
		defer f.Close() //nolint:errcheck // read-only
		return f.Stat()
	}
	target, rel, ok := m.route(name)
	if !ok {
		info, err := m.base.StatContext(ctx, name)
		return info, fixErr(err, name)
	}
	info, err := target.StatContext(ctx, rel)
	if err != nil {
		return nil, fixErr(err, name)
	}
	if rel == "." && name != "." {
		info = renameInfo(info, path.Base(name))
	}
	return info, nil
}

// StatTyped is like Stat but also reports the Type of the file system that
// serves name: the mounted FS (or its own leaf, for nested composites) below a
// mount point, the base otherwise. Synthesized directories report the base's
// type.
func (m *mountFS) StatTyped(name string) (TypedFileInfo, error) {
	return m.StatTypedContext(noCtx, name)
}

// StatTypedContext is like StatTyped but passes ctx to the file systems that
// serve name.
func (m *mountFS) StatTypedContext(ctx context.Context, name string) (TypedFileInfo, error) {
	if err := checkCtx(ctx, "stat", name); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) {
		return nil, invalid("stat", name)
	}
	target, rel, ok := m.route(name)
	if len(m.childNames(name)) > 0 {
		info, err := m.StatContext(ctx, name)
		if err != nil {
			return nil, err
		}
		kind := m.typ
		under := m.base
		urel := name
		if ok {
			under, urel = target, rel
		}
		if ti, terr := statTypedCtx(ctx, under, urel); terr == nil && ti.IsDir() {
			kind = ti.FSType()
		}
		return WithFSType(info, kind), nil
	}
	if !ok {
		ti, err := statTypedCtx(ctx, m.base, name)
		if err != nil {
			return nil, fixErr(err, name)
		}
		return ti, nil
	}
	ti, err := statTypedCtx(ctx, target, rel)
	if err != nil {
		return nil, fixErr(err, name)
	}
	if rel == "." && name != "." {
		return WithFSType(renameInfo(ti, path.Base(name)), ti.FSType()), nil
	}
	return ti, nil
}

// ReadFile reads the named file.
func (m *mountFS) ReadFile(name string) ([]byte, error) { return m.ReadFileContext(noCtx, name) }

// ReadFileContext is like ReadFile but passes ctx to the file system that
// serves name.
func (m *mountFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := checkCtx(ctx, "readfile", name); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) {
		return nil, invalid("readfile", name)
	}
	if len(m.childNames(name)) > 0 {
		return nil, &PathError{Op: "read", Path: name, Err: errMountIsDir}
	}
	target, rel, ok := m.route(name)
	if !ok {
		b, err := m.base.ReadFileContext(ctx, name)
		return b, fixErr(err, name)
	}
	b, err := target.ReadFileContext(ctx, rel)
	return b, fixErr(err, name)
}

// ReadDir reads the named directory, sorted by file name.
func (m *mountFS) ReadDir(name string) ([]DirEntry, error) { return m.ReadDirContext(noCtx, name) }

// ReadDirContext is like ReadDir but passes ctx to the file systems involved.
func (m *mountFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", name); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) {
		return nil, invalid("readdir", name)
	}
	if len(m.childNames(name)) == 0 {
		target, rel, ok := m.route(name)
		if !ok {
			ents, err := m.base.ReadDirContext(ctx, name)
			return ents, fixErr(err, name)
		}
		ents, err := target.ReadDirContext(ctx, rel)
		return ents, fixErr(err, name)
	}
	f, err := m.OpenContext(ctx, name)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	return f.ReadDirContext(ctx, -1)
}

// Sub returns an FS rooted at dir. The result keeps the type of m and the
// mount points below dir.
func (m *mountFS) Sub(dir string) (fs.FS, error) {
	if !fs.ValidPath(dir) {
		return nil, invalid("sub", dir)
	}
	if dir == "." {
		return m, nil
	}
	var base FS
	var err error
	if target, rel, ok := m.route(dir); ok {
		base, err = Sub(target, rel)
	} else {
		base, err = Sub(m.base, dir)
	}
	if err != nil {
		// A synthesized directory (an ancestor of a mount point) need not
		// exist below it; Open and ReadDir treat it as empty, so Sub does too.
		if len(m.childNames(dir)) == 0 || (!errors.Is(err, ErrNotExist) && !errors.Is(err, errNotDir)) {
			return nil, fixErr(err, dir)
		}
		base = Union()
	}
	var mounts []mountPoint
	for _, mp := range m.mounts {
		if strings.HasPrefix(mp.path, dir+"/") {
			mounts = append(mounts, mountPoint{path: mp.path[len(dir)+1:], fs: mp.fs})
		}
	}
	slices.SortFunc(mounts, func(a, b mountPoint) int { return strings.Compare(a.path, b.path) })
	return newMountFS(m.typ, Wrap(m.typ, base), mounts), nil
}

var errMountIsDir = errors.New("is a directory")

// renamedInfo overrides the name of a [FileInfo].
type renamedInfo struct {
	FileInfo
	name string
}

func (r renamedInfo) Name() string { return r.name }

// renamedIdentityInfo is a renamedInfo that keeps FileID and Version.
type renamedIdentityInfo struct {
	renamedInfo
	id IdentityInfo
}

func (r renamedIdentityInfo) FileID() string  { return r.id.FileID() }
func (r renamedIdentityInfo) Version() string { return r.id.Version() }

// renameInfo returns info under a new name, preserving [IdentityInfo].
func renameInfo(info FileInfo, name string) FileInfo {
	r := renamedInfo{FileInfo: info, name: name}
	if id, ok := info.(IdentityInfo); ok {
		return renamedIdentityInfo{renamedInfo: r, id: id}
	}
	return r
}

// synthDirInfo describes a synthesized directory.
type synthDirInfo struct{ name string }

func (s synthDirInfo) Name() string     { return s.name }
func (synthDirInfo) Size() int64        { return 0 }
func (synthDirInfo) Mode() FileMode     { return ModeDir | 0o555 }
func (synthDirInfo) ModTime() time.Time { return time.Time{} }
func (synthDirInfo) IsDir() bool        { return true }
func (synthDirInfo) Sys() any           { return nil }

// mountDir is a directory that merges an optional underlying directory with
// entries that lead to mount points.
type mountDir struct {
	dirNoSeek
	m        *mountFS
	name     string
	under    File // underlying directory, or nil if synthesized
	children []string

	closed  bool
	loaded  bool
	entries []DirEntry
	off     int
}

func (d *mountDir) baseName() string {
	if d.name == "." {
		return "."
	}
	return path.Base(d.name)
}

func (d *mountDir) Stat() (FileInfo, error) {
	if d.closed {
		return nil, &PathError{Op: "stat", Path: d.name, Err: ErrClosed}
	}
	if d.under == nil {
		return synthDirInfo{name: d.baseName()}, nil
	}
	info, err := d.under.Stat()
	if err != nil {
		return nil, fixErr(err, d.name)
	}
	if d.name != "." {
		info = renameInfo(info, d.baseName())
	}
	return info, nil
}

func (d *mountDir) Read(p []byte) (int, error) { return d.ReadContext(noCtx, p) }

func (d *mountDir) ReadContext(ctx context.Context, _ []byte) (int, error) {
	if err := checkCtx(ctx, "read", d.name); err != nil {
		return 0, err
	}
	if d.closed {
		return 0, &PathError{Op: "read", Path: d.name, Err: ErrClosed}
	}
	return 0, &PathError{Op: "read", Path: d.name, Err: errMountIsDir}
}

func (d *mountDir) Close() error {
	if d.closed {
		return &PathError{Op: "close", Path: d.name, Err: ErrClosed}
	}
	d.closed = true
	if d.under != nil {
		return d.under.Close()
	}
	return nil
}

func (d *mountDir) load(ctx context.Context) error {
	var ents []DirEntry
	if d.under != nil {
		var err error
		ents, err = d.under.ReadDirContext(ctx, -1)
		if err != nil {
			return fixErr(err, d.name)
		}
		ents = slices.DeleteFunc(ents, func(e DirEntry) bool {
			return slices.Contains(d.children, e.Name())
		})
	}
	for _, c := range d.children {
		info, err := d.m.StatContext(ctx, joinName(d.name, c))
		if err != nil {
			info = synthDirInfo{name: c}
		}
		ents = append(ents, fs.FileInfoToDirEntry(info))
	}
	slices.SortFunc(ents, func(a, b DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	d.entries, d.loaded = ents, true
	return nil
}

func (d *mountDir) ReadDir(n int) ([]DirEntry, error) { return d.ReadDirContext(noCtx, n) }

func (d *mountDir) ReadDirContext(ctx context.Context, n int) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", d.name); err != nil {
		return nil, err
	}
	if d.closed {
		return nil, &PathError{Op: "readdir", Path: d.name, Err: ErrClosed}
	}
	if !d.loaded {
		if err := d.load(ctx); err != nil {
			return nil, err
		}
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
