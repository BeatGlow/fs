package fs

import (
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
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
}

var (
	_ FS          = (*mountFS)(nil)
	_ ReadDirFS   = (*mountFS)(nil)
	_ ReadFileFS  = (*mountFS)(nil)
	_ StatFS      = (*mountFS)(nil)
	_ SubFS       = (*mountFS)(nil)
	_ TypedStatFS = (*mountFS)(nil)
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
// Mount panics if path does not satisfy [iofs.ValidPath] or if base or other
// is nil.
func Mount(base FS, path string, other FS) FS {
	if !iofs.ValidPath(path) {
		panic(fmt.Sprintf("fs: Mount: invalid mount path %q", path))
	}
	if base == nil || other == nil {
		panic("fs: Mount: nil file system")
	}
	m := &mountFS{typ: base.Type(), base: base}
	if mb, ok := base.(*mountFS); ok {
		m.typ, m.base = mb.typ, mb.base
		m.mounts = slices.Clone(mb.mounts)
	}
	mp := mountPoint{path: path, fs: other}
	i, found := slices.BinarySearchFunc(m.mounts, path, func(e mountPoint, t string) int {
		return strings.Compare(e.path, t)
	})
	if found {
		m.mounts[i] = mp
	} else {
		m.mounts = slices.Insert(m.mounts, i, mp)
	}
	return m
}

// Type reports the type of the base file system.
func (m *mountFS) Type() string { return m.typ }

// route finds the mount with the longest path covering name and returns its
// file system and the name relative to it.
func (m *mountFS) route(name string) (target FS, rel string, ok bool) {
	best := -1
	for i, mp := range m.mounts {
		if mp.path != "." && name != mp.path && !strings.HasPrefix(name, mp.path+"/") {
			continue
		}
		if best < 0 || mountDepth(mp.path) > mountDepth(m.mounts[best].path) {
			best = i
		}
	}
	if best < 0 {
		return nil, "", false
	}
	mp := m.mounts[best]
	switch {
	case mp.path == ".":
		rel = name
	case name == mp.path:
		rel = "."
	default:
		rel = name[len(mp.path)+1:]
	}
	return mp.fs, rel, true
}

func mountDepth(p string) int {
	if p == "." {
		return 0
	}
	return len(p)
}

// childNames lists, sorted, the names of the entries of directory name that
// lead to mount points.
func (m *mountFS) childNames(name string) []string {
	var out []string
	for _, mp := range m.mounts {
		var rest string
		switch {
		case mp.path == ".":
			continue
		case name == ".":
			rest = mp.path
		case strings.HasPrefix(mp.path, name+"/"):
			rest = mp.path[len(name)+1:]
		default:
			continue
		}
		comp, _, _ := strings.Cut(rest, "/")
		out = append(out, comp)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func joinName(dir, elem string) string {
	if dir == "." {
		return elem
	}
	return dir + "/" + elem
}

// fixErr rewrites the path of a *PathError to the name the caller used.
func fixErr(err error, name string) error {
	var pe *PathError
	if errors.As(err, &pe) {
		return &PathError{Op: pe.Op, Path: name, Err: pe.Err}
	}
	return err
}

func invalid(op, name string) error {
	return &PathError{Op: op, Path: name, Err: ErrInvalid}
}

// Open opens the named file.
func (m *mountFS) Open(name string) (File, error) {
	if !iofs.ValidPath(name) {
		return nil, invalid("open", name)
	}
	target, rel, ok := m.route(name)
	var (
		f   File
		err error
	)
	if ok {
		f, err = target.Open(rel)
	} else {
		f, err = m.base.Open(name)
	}
	children := m.childNames(name)
	if len(children) == 0 {
		if err != nil {
			return nil, fixErr(err, name)
		}
		if ok && rel == "." && name != "." {
			if _, isDir := f.(ReadDirFile); isDir {
				return &mountDir{m: m, name: name, under: f}, nil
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
		info, serr := f.Stat()
		_, isRD := f.(ReadDirFile)
		if serr != nil || !info.IsDir() || !isRD {
			_ = f.Close()
			f = nil
		}
	}
	return &mountDir{m: m, name: name, under: f, children: children}, nil
}

// Stat returns the FileInfo for the named file.
func (m *mountFS) Stat(name string) (FileInfo, error) {
	if !iofs.ValidPath(name) {
		return nil, invalid("stat", name)
	}
	if len(m.childNames(name)) > 0 {
		f, err := m.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close() //nolint:errcheck // read-only
		return f.Stat()
	}
	target, rel, ok := m.route(name)
	if !ok {
		info, err := iofs.Stat(m.base, name)
		return info, fixErr(err, name)
	}
	info, err := iofs.Stat(target, rel)
	if err != nil {
		return nil, fixErr(err, name)
	}
	if rel == "." && name != "." {
		info = renamedInfo{FileInfo: info, name: path.Base(name)}
	}
	return info, nil
}

// StatTyped is like Stat but also reports the Type of the file system that
// serves name: the mounted FS (or its own leaf, for nested composites) below a
// mount point, the base otherwise. Synthesized directories report the base's
// type.
func (m *mountFS) StatTyped(name string) (TypedFileInfo, error) {
	if !iofs.ValidPath(name) {
		return nil, invalid("stat", name)
	}
	target, rel, ok := m.route(name)
	if len(m.childNames(name)) > 0 {
		info, err := m.Stat(name)
		if err != nil {
			return nil, err
		}
		kind := m.typ
		under := m.base
		urel := name
		if ok {
			under, urel = target, rel
		}
		if ti, terr := StatTyped(under, urel); terr == nil && ti.IsDir() {
			kind = ti.FSType()
		}
		return WithFSType(info, kind), nil
	}
	if !ok {
		ti, err := StatTyped(m.base, name)
		if err != nil {
			return nil, fixErr(err, name)
		}
		return ti, nil
	}
	ti, err := StatTyped(target, rel)
	if err != nil {
		return nil, fixErr(err, name)
	}
	if rel == "." && name != "." {
		return WithFSType(renamedInfo{FileInfo: ti, name: path.Base(name)}, ti.FSType()), nil
	}
	return ti, nil
}

// ReadFile reads the named file.
func (m *mountFS) ReadFile(name string) ([]byte, error) {
	if !iofs.ValidPath(name) {
		return nil, invalid("readfile", name)
	}
	if len(m.childNames(name)) > 0 {
		return nil, &PathError{Op: "read", Path: name, Err: errMountIsDir}
	}
	target, rel, ok := m.route(name)
	if !ok {
		b, err := iofs.ReadFile(m.base, name)
		return b, fixErr(err, name)
	}
	b, err := iofs.ReadFile(target, rel)
	return b, fixErr(err, name)
}

// ReadDir reads the named directory, sorted by file name.
func (m *mountFS) ReadDir(name string) ([]DirEntry, error) {
	if !iofs.ValidPath(name) {
		return nil, invalid("readdir", name)
	}
	if len(m.childNames(name)) == 0 {
		target, rel, ok := m.route(name)
		if !ok {
			ents, err := iofs.ReadDir(m.base, name)
			return ents, fixErr(err, name)
		}
		ents, err := iofs.ReadDir(target, rel)
		return ents, fixErr(err, name)
	}
	f, err := m.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	return f.(ReadDirFile).ReadDir(-1)
}

// Sub returns an FS rooted at dir. The result keeps the type of m and the
// mount points below dir.
func (m *mountFS) Sub(dir string) (iofs.FS, error) {
	if !iofs.ValidPath(dir) {
		return nil, invalid("sub", dir)
	}
	if dir == "." {
		return m, nil
	}
	var base iofs.FS
	var err error
	if target, rel, ok := m.route(dir); ok {
		base, err = iofs.Sub(target, rel)
	} else {
		base, err = iofs.Sub(m.base, dir)
	}
	if err != nil {
		return nil, fixErr(err, dir)
	}
	sub := &mountFS{typ: m.typ, base: Wrap(m.typ, base)}
	for _, mp := range m.mounts {
		if strings.HasPrefix(mp.path, dir+"/") {
			sub.mounts = append(sub.mounts, mountPoint{path: mp.path[len(dir)+1:], fs: mp.fs})
		}
	}
	slices.SortFunc(sub.mounts, func(a, b mountPoint) int { return strings.Compare(a.path, b.path) })
	return sub, nil
}

var errMountIsDir = errors.New("is a directory")

// renamedInfo overrides the name of a FileInfo.
type renamedInfo struct {
	FileInfo
	name string
}

func (r renamedInfo) Name() string { return r.name }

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
		info = renamedInfo{FileInfo: info, name: d.baseName()}
	}
	return info, nil
}

func (d *mountDir) Read([]byte) (int, error) {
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

func (d *mountDir) load() error {
	var ents []DirEntry
	if d.under != nil {
		var err error
		ents, err = d.under.(ReadDirFile).ReadDir(-1)
		if err != nil {
			return fixErr(err, d.name)
		}
		ents = slices.DeleteFunc(ents, func(e DirEntry) bool {
			return slices.Contains(d.children, e.Name())
		})
	}
	for _, c := range d.children {
		info, err := d.m.Stat(joinName(d.name, c))
		if err != nil {
			info = synthDirInfo{name: c}
		}
		ents = append(ents, iofs.FileInfoToDirEntry(info))
	}
	slices.SortFunc(ents, func(a, b DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	d.entries, d.loaded = ents, true
	return nil
}

func (d *mountDir) ReadDir(n int) ([]DirEntry, error) {
	if d.closed {
		return nil, &PathError{Op: "readdir", Path: d.name, Err: ErrClosed}
	}
	if !d.loaded {
		if err := d.load(); err != nil {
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
