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

// MemoryFile describes an entry for [NewMemoryFromFiles]. If Mode has [ModeDir]
// set the entry is a directory and Data is ignored. A zero Mode on a file means
// 0o444.
type MemoryFile struct {
	Data    []byte
	Mode    FileMode
	ModTime time.Time
}

// Memory is an immutable in-memory FS. It is safe for concurrent use.
type Memory struct {
	nodes map[string]*memNode // keyed by full path from the original root
	root  string              // "." or a directory prefix (for Sub views)
}

var (
	_ FS         = (*Memory)(nil)
	_ ReadFileFS = (*Memory)(nil)
	_ ReadDirFS  = (*Memory)(nil)
	_ StatFS     = (*Memory)(nil)
	_ SubFS      = (*Memory)(nil)
)

type memNode struct {
	data    []byte
	mode    FileMode
	modTime time.Time

	// info and de are built once with the node, so Stat, Open and ReadDir
	// return pointers into the node instead of allocating per call.
	info memInfo
	de   memDirEntry

	children []string   // full paths of the entries, only while NewMemoryFromFiles builds the tree
	kids     []*memNode // entries sorted by name (directories only)
}

// newMemNode returns a node for the entry at full path.
func newMemNode(full string, mode FileMode, modTime time.Time, data []byte) *memNode {
	n := &memNode{data: data, mode: mode, modTime: modTime}
	n.info = memInfo{name: path.Base(full), n: n}
	n.de = memDirEntry{info: &n.info}
	return n
}

func (n *memNode) isDir() bool { return n.mode.IsDir() }

// NewMemory returns a [Memory] holding files, a map of slash-separated paths to
// contents. Data is copied and parent directories are created implicitly. It
// panics if a name is not a valid [io/fs] path (or is "."), or if a name is
// both a file and a parent directory of another name.
func NewMemory(files map[string][]byte) *Memory {
	m := make(map[string]*MemoryFile, len(files))
	for name, data := range files {
		m[name] = &MemoryFile{Data: data}
	}
	return NewMemoryFromFiles(m)
}

// NewMemoryFromFiles is like [NewMemory] but allows setting modes, directories
// and modification times. It panics under the same conditions as [NewMemory].
func NewMemoryFromFiles(files map[string]*MemoryFile) *Memory {
	nodes := make(map[string]*memNode, len(files)+1)
	nodes["."] = newMemNode(".", ModeDir|0o555, time.Time{}, nil)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !fs.ValidPath(name) || name == "." {
			panic(fmt.Sprintf("fs: NewMemory: invalid file name %q", name))
		}
		f := files[name]
		if f == nil {
			panic(fmt.Sprintf("fs: NewMemory: nil MemoryFile for %q", name))
		}
		mode := f.Mode
		var data []byte
		if !mode.IsDir() {
			if mode == 0 {
				mode = 0o444
			}
			data = slices.Clone(f.Data)
			if data == nil {
				data = []byte{}
			}
		}
		n := newMemNode(name, mode, f.ModTime, data)
		created := true
		if old, ok := nodes[name]; ok {
			// Created implicitly as a parent earlier (sorted order makes
			// this only possible for directories); the explicit entry wins.
			if !n.isDir() || !old.isDir() {
				panic(fmt.Sprintf("fs: NewMemory: conflicting entry %q", name))
			}
			n.children = old.children
			created = false // its parent already lists it
		}
		nodes[name] = n
		// Link the entry into its parent, creating missing parents. Names
		// arrive sorted and unique, so an entry is listed once, when it is
		// created, and the walk stops at the first parent that already exists
		// (it was linked, and its ancestors checked, when it was created).
		for child, childNew := name, created; child != "."; {
			parent := path.Dir(child)
			p, ok := nodes[parent]
			switch {
			case !ok:
				p = newMemNode(parent, ModeDir|0o555, time.Time{}, nil)
				nodes[parent] = p
			case !p.isDir():
				panic(fmt.Sprintf("fs: NewMemory: %q is a file but %q is beneath it", parent, name))
			}
			if childNew {
				p.children = append(p.children, child)
			}
			if ok {
				break
			}
			child, childNew = parent, true
		}
	}
	for _, n := range nodes {
		if len(n.children) == 0 {
			continue
		}
		n.kids = make([]*memNode, len(n.children))
		for i, c := range n.children {
			n.kids[i] = nodes[c]
		}
		slices.SortFunc(n.kids, func(a, b *memNode) int { return strings.Compare(a.info.name, b.info.name) })
		n.children = nil
	}
	return &Memory{nodes: nodes, root: "."}
}

// Type reports "memory".
func (m *Memory) Type() string { return "memory" }

func (m *Memory) full(name string) string {
	if m.root == "." {
		return name
	}
	if name == "." {
		return m.root
	}
	return m.root + "/" + name
}

func (m *Memory) lookup(op, name string) (string, *memNode, error) {
	if !fs.ValidPath(name) {
		return "", nil, &PathError{Op: op, Path: name, Err: ErrInvalid}
	}
	full := m.full(name)
	n, ok := m.nodes[full]
	if !ok {
		return "", nil, &PathError{Op: op, Path: name, Err: ErrNotExist}
	}
	return full, n, nil
}

// Open opens the named file or directory.
func (m *Memory) Open(name string) (fs.File, error) { return openPlain(m, name) }

// OpenContext is like [Memory.Open] but returns a [File] and honours ctx.
func (m *Memory) OpenContext(ctx context.Context, name string) (File, error) {
	if err := checkCtx(ctx, "open", name); err != nil {
		return nil, err
	}
	_, n, err := m.lookup("open", name)
	if err != nil {
		return nil, err
	}
	info := &n.info
	if n.isDir() {
		return &memDir{dirNoSeek: dirNoSeek{name}, m: m, path: name, info: info, n: n}, nil
	}
	return &memFile{notDir: notDir{name}, path: name, info: info, data: n.data}, nil
}

// ReadFile returns a copy of the named file's contents.
func (m *Memory) ReadFile(name string) ([]byte, error) { return m.ReadFileContext(noCtx, name) }

// ReadFileContext is like [Memory.ReadFile] but honours ctx.
func (m *Memory) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := checkCtx(ctx, "readfile", name); err != nil {
		return nil, err
	}
	_, n, err := m.lookup("readfile", name)
	if err != nil {
		return nil, err
	}
	if n.isDir() {
		return nil, &PathError{Op: "readfile", Path: name, Err: errMemIsDir}
	}
	return slices.Clone(n.data), nil
}

// ReadDir returns the entries of the named directory sorted by name.
func (m *Memory) ReadDir(name string) ([]DirEntry, error) { return m.ReadDirContext(noCtx, name) }

// ReadDirContext is like [Memory.ReadDir] but honours ctx.
func (m *Memory) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", name); err != nil {
		return nil, err
	}
	_, n, err := m.lookup("readdir", name)
	if err != nil {
		return nil, err
	}
	if !n.isDir() {
		return nil, &PathError{Op: "readdir", Path: name, Err: errMemNotDir}
	}
	return m.entries(n), nil
}

// entries returns a new slice of the directory entries of n.
func (m *Memory) entries(n *memNode) []DirEntry { return dirEntries(n.kids) }

func dirEntries(kids []*memNode) []DirEntry {
	out := make([]DirEntry, len(kids))
	for i, k := range kids {
		out[i] = &k.de
	}
	return out
}

// Stat returns file info for the named file or directory.
func (m *Memory) Stat(name string) (FileInfo, error) { return m.StatContext(noCtx, name) }

// StatContext is like [Memory.Stat] but honours ctx.
func (m *Memory) StatContext(ctx context.Context, name string) (FileInfo, error) {
	if err := checkCtx(ctx, "stat", name); err != nil {
		return nil, err
	}
	_, n, err := m.lookup("stat", name)
	if err != nil {
		return nil, err
	}
	return &n.info, nil
}

// Sub returns a view of the subtree rooted at dir, itself a *Memory.
func (m *Memory) Sub(dir string) (fs.FS, error) {
	full, n, err := m.lookup("sub", dir)
	if err != nil {
		return nil, err
	}
	if !n.isDir() {
		return nil, &PathError{Op: "sub", Path: dir, Err: errMemNotDir}
	}
	return &Memory{nodes: m.nodes, root: full}, nil
}

var (
	errMemIsDir  = errors.New("is a directory")
	errMemNotDir = errors.New("not a directory")
)

type memInfo struct {
	name string
	n    *memNode
}

func (i *memInfo) Name() string       { return i.name }
func (i *memInfo) Size() int64        { return int64(len(i.n.data)) }
func (i *memInfo) Mode() FileMode     { return i.n.mode }
func (i *memInfo) ModTime() time.Time { return i.n.modTime }
func (i *memInfo) IsDir() bool        { return i.n.isDir() }
func (i *memInfo) Sys() any           { return nil }

// memDirEntry is the [DirEntry] of a node. It is embedded in the node, so
// listing a directory allocates only the slice.
type memDirEntry struct{ info *memInfo }

func (e *memDirEntry) Name() string            { return e.info.name }
func (e *memDirEntry) IsDir() bool             { return e.info.n.isDir() }
func (e *memDirEntry) Type() FileMode          { return e.info.n.mode.Type() }
func (e *memDirEntry) Info() (FileInfo, error) { return e.info, nil }
func (e *memDirEntry) String() string          { return fs.FormatDirEntry(e) }

// memFile is an open regular file. A single handle is not safe for
// concurrent use, matching [os.File] semantics for the offset.
type memFile struct {
	notDir
	path   string
	info   *memInfo
	data   []byte
	off    int64
	closed bool
}

var (
	_ File        = (*memFile)(nil)
	_ io.ReaderAt = (*memFile)(nil)
	_ io.Seeker   = (*memFile)(nil)
	_ File        = (*memDir)(nil)
	_ io.ReaderAt = (*memDir)(nil)
	_ io.Seeker   = (*memDir)(nil)
	_ ReadDirFile = (*memDir)(nil)
)

func (f *memFile) Stat() (FileInfo, error) {
	if f.closed {
		return nil, &PathError{Op: "stat", Path: f.path, Err: ErrClosed}
	}
	return f.info, nil
}

func (f *memFile) Close() error {
	if f.closed {
		return &PathError{Op: "close", Path: f.path, Err: ErrClosed}
	}
	f.closed = true
	return nil
}

func (f *memFile) Read(b []byte) (int, error) { return f.ReadContext(noCtx, b) }

func (f *memFile) ReadContext(ctx context.Context, b []byte) (int, error) {
	if err := checkCtx(ctx, "read", f.path); err != nil {
		return 0, err
	}
	if f.closed {
		return 0, &PathError{Op: "read", Path: f.path, Err: ErrClosed}
	}
	if f.off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(b, f.data[f.off:])
	f.off += int64(n)
	return n, nil
}

func (f *memFile) ReadAt(b []byte, off int64) (int, error) { return f.ReadAtContext(noCtx, b, off) }

func (f *memFile) ReadAtContext(ctx context.Context, b []byte, off int64) (int, error) {
	if err := checkCtx(ctx, "read", f.path); err != nil {
		return 0, err
	}
	if f.closed {
		return 0, &PathError{Op: "read", Path: f.path, Err: ErrClosed}
	}
	if off < 0 {
		return 0, &PathError{Op: "read", Path: f.path, Err: ErrInvalid}
	}
	if off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(b, f.data[off:])
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

func (f *memFile) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(noCtx, offset, whence)
}

func (f *memFile) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	if err := checkCtx(ctx, "seek", f.path); err != nil {
		return 0, err
	}
	if f.closed {
		return 0, &PathError{Op: "seek", Path: f.path, Err: ErrClosed}
	}
	var abs int64
	switch whence {
	case io.SeekStart:
		abs = offset
	case io.SeekCurrent:
		abs = f.off + offset
	case io.SeekEnd:
		abs = int64(len(f.data)) + offset
	default:
		return 0, &PathError{Op: "seek", Path: f.path, Err: ErrInvalid}
	}
	if abs < 0 {
		return 0, &PathError{Op: "seek", Path: f.path, Err: ErrInvalid}
	}
	f.off = abs
	return abs, nil
}

// memDir is an open directory.
type memDir struct {
	dirNoSeek
	m      *Memory
	path   string
	info   *memInfo
	n      *memNode
	off    int
	closed bool
}

func (d *memDir) Stat() (FileInfo, error) {
	if d.closed {
		return nil, &PathError{Op: "stat", Path: d.path, Err: ErrClosed}
	}
	return d.info, nil
}

func (d *memDir) Close() error {
	if d.closed {
		return &PathError{Op: "close", Path: d.path, Err: ErrClosed}
	}
	d.closed = true
	return nil
}

func (d *memDir) Read(p []byte) (int, error) { return d.ReadContext(noCtx, p) }

func (d *memDir) ReadContext(ctx context.Context, _ []byte) (int, error) {
	if err := checkCtx(ctx, "read", d.path); err != nil {
		return 0, err
	}
	if d.closed {
		return 0, &PathError{Op: "read", Path: d.path, Err: ErrClosed}
	}
	return 0, &PathError{Op: "read", Path: d.path, Err: errMemIsDir}
}

func (d *memDir) ReadDir(count int) ([]DirEntry, error) { return d.ReadDirContext(noCtx, count) }

func (d *memDir) ReadDirContext(ctx context.Context, count int) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", d.path); err != nil {
		return nil, err
	}
	if d.closed {
		return nil, &PathError{Op: "readdir", Path: d.path, Err: ErrClosed}
	}
	rest := d.n.kids[d.off:]
	if count <= 0 {
		d.off += len(rest)
		return dirEntries(rest), nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	count = min(count, len(rest))
	d.off += count
	return dirEntries(rest[:count]), nil
}
