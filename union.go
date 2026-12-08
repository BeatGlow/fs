package fs

import (
	"context"
	"errors"
	"io"
	iofs "io/fs"
	"slices"
	"strings"
	"time"
)

var (
	errIsDir  = errors.New("is a directory")
	errNotDir = errors.New("not a directory")
)

// Union returns a read-only file system that overlays fss. Layers are
// consulted in order: the first layer containing a path wins. Directories
// that exist in several layers are merged, with earlier layers shadowing
// later ones for entries of the same name. Union with no layers is an empty
// file system whose root is an empty directory.
func Union(fss ...FS) FS {
	layers := make([]FS, 0, len(fss))
	for _, f := range fss {
		if f != nil {
			layers = append(layers, f)
		}
	}
	return &unionFS{layers: layers}
}

type unionFS struct {
	layers []FS
}

var (
	_ TypedStatFS = (*unionFS)(nil)
	_ iofs.SubFS  = (*unionFS)(nil)
	_ ReadFileFS  = (*unionFS)(nil)
	_ ReadDirFS   = (*unionFS)(nil)
	_ StatFS      = (*unionFS)(nil)
	_ File        = (*unionDir)(nil)
	_ ReadDirFile = (*unionDir)(nil)
)

// Type reports "union".
func (u *unionFS) Type() string { return "union" }

func (u *unionFS) validate(op, name string) error {
	if !iofs.ValidPath(name) {
		return &PathError{Op: op, Path: name, Err: ErrInvalid}
	}
	return nil
}

// shadowed reports whether, in layer l, a proper ancestor of name exists as a
// non-directory. Such a file hides everything below it, including whatever
// later layers hold at name.
func shadowed(ctx context.Context, l FS, name string) (bool, error) {
	for i := 0; i < len(name); i++ {
		if name[i] != '/' {
			continue
		}
		info, err := l.StatContext(ctx, name[:i])
		if err != nil {
			if errors.Is(err, ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		if !info.IsDir() {
			return true, nil
		}
	}
	return false, nil
}

// Open opens the named file from the first layer that has it. Directories
// are returned as a merged view of all layers holding a directory at name.
func (u *unionFS) Open(name string) (iofs.File, error) { return openPlain(u, name) }

// OpenContext is like Open but returns a File and passes ctx to the layers.
func (u *unionFS) OpenContext(ctx context.Context, name string) (File, error) {
	if err := checkCtx(ctx, "open", name); err != nil {
		return nil, err
	}
	if err := u.validate("open", name); err != nil {
		return nil, err
	}
	if len(u.layers) == 0 && name == "." {
		return &unionDir{dirNoSeek: dirNoSeek{name}, fsys: u, name: name, info: emptyRootInfo{}}, nil
	}
	for _, l := range u.layers {
		f, err := l.OpenContext(ctx, name)
		if err != nil {
			if !errors.Is(err, ErrNotExist) {
				return nil, err
			}
			if stop, serr := shadowed(ctx, l, name); serr != nil {
				return nil, serr
			} else if stop {
				break
			}
			continue
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if !info.IsDir() {
			return f, nil
		}
		return &unionDir{dirNoSeek: dirNoSeek{name}, fsys: u, name: name, first: f, info: info}, nil
	}
	return nil, &PathError{Op: "open", Path: name, Err: ErrNotExist}
}

// Stat returns the FileInfo of name from the first layer that has it.
func (u *unionFS) Stat(name string) (FileInfo, error) { return u.StatContext(noCtx, name) }

// StatContext is like Stat but passes ctx to the layers.
func (u *unionFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	if err := checkCtx(ctx, "stat", name); err != nil {
		return nil, err
	}
	if err := u.validate("stat", name); err != nil {
		return nil, err
	}
	if len(u.layers) == 0 && name == "." {
		return emptyRootInfo{}, nil
	}
	for _, l := range u.layers {
		info, err := l.StatContext(ctx, name)
		if err != nil {
			if !errors.Is(err, ErrNotExist) {
				return nil, err
			}
			if stop, serr := shadowed(ctx, l, name); serr != nil {
				return nil, serr
			} else if stop {
				break
			}
			continue
		}
		return info, nil
	}
	return nil, &PathError{Op: "stat", Path: name, Err: ErrNotExist}
}

// StatTyped is like Stat but also reports the Type of the layer that serves
// name. Nested composites report their own leaf file system's type.
func (u *unionFS) StatTyped(name string) (TypedFileInfo, error) {
	return u.StatTypedContext(noCtx, name)
}

// StatTypedContext is like StatTyped but passes ctx to the layers.
func (u *unionFS) StatTypedContext(ctx context.Context, name string) (TypedFileInfo, error) {
	if err := checkCtx(ctx, "stat", name); err != nil {
		return nil, err
	}
	if err := u.validate("stat", name); err != nil {
		return nil, err
	}
	if len(u.layers) == 0 && name == "." {
		return WithFSType(emptyRootInfo{}, u.Type()), nil
	}
	for _, l := range u.layers {
		info, err := statTypedCtx(ctx, l, name)
		if err != nil {
			if !errors.Is(err, ErrNotExist) {
				return nil, err
			}
			if stop, serr := shadowed(ctx, l, name); serr != nil {
				return nil, serr
			} else if stop {
				break
			}
			continue
		}
		return info, nil
	}
	return nil, &PathError{Op: "stat", Path: name, Err: ErrNotExist}
}

// ReadFile reads the named file from the first layer that has it.
func (u *unionFS) ReadFile(name string) ([]byte, error) { return u.ReadFileContext(noCtx, name) }

// ReadFileContext is like ReadFile but passes ctx to the layers.
func (u *unionFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := checkCtx(ctx, "readfile", name); err != nil {
		return nil, err
	}
	if err := u.validate("readfile", name); err != nil {
		return nil, err
	}
	if len(u.layers) == 0 && name == "." {
		return nil, &PathError{Op: "read", Path: name, Err: errIsDir}
	}
	for _, l := range u.layers {
		b, err := l.ReadFileContext(ctx, name)
		if err != nil {
			if !errors.Is(err, ErrNotExist) {
				return nil, err
			}
			if stop, serr := shadowed(ctx, l, name); serr != nil {
				return nil, serr
			} else if stop {
				break
			}
			continue
		}
		return b, nil
	}
	return nil, &PathError{Op: "readfile", Path: name, Err: ErrNotExist}
}

// ReadDir reads the merged, name-sorted contents of the directory name.
func (u *unionFS) ReadDir(name string) ([]DirEntry, error) { return u.ReadDirContext(noCtx, name) }

// ReadDirContext is like ReadDir but passes ctx to the layers.
func (u *unionFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", name); err != nil {
		return nil, err
	}
	if err := u.validate("readdir", name); err != nil {
		return nil, err
	}
	info, err := u.StatContext(ctx, name)
	if err != nil {
		var pe *PathError
		if errors.As(err, &pe) && pe.Op == "stat" {
			return nil, &PathError{Op: "readdir", Path: pe.Path, Err: pe.Err}
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, &PathError{Op: "readdir", Path: name, Err: errNotDir}
	}
	return u.mergeEntries(ctx, name)
}

// mergeEntries merges the entries of every layer in which name is a
// directory. Earlier layers shadow later ones.
func (u *unionFS) mergeEntries(ctx context.Context, name string) ([]DirEntry, error) {
	entries := []DirEntry{}
	first := true
	for _, l := range u.layers {
		info, err := l.StatContext(ctx, name)
		if err != nil {
			if !errors.Is(err, ErrNotExist) {
				return nil, err
			}
			if stop, serr := shadowed(ctx, l, name); serr != nil {
				return nil, serr
			} else if stop {
				break
			}
			continue
		}
		if !info.IsDir() {
			break // a file hides everything below it in later layers
		}
		des, err := l.ReadDirContext(ctx, name)
		if err != nil {
			return nil, err
		}
		// The layers list their entries sorted by name, so the merged
		// listing is built by merging sorted runs. An unsorted answer is
		// sorted (stably, on a copy) first.
		if !slices.IsSortedFunc(des, compareEntries) {
			des = slices.Clone(des)
			slices.SortStableFunc(des, compareEntries)
		}
		if first {
			entries = mergeSorted(nil, des)
			first = false
		} else {
			entries = mergeSorted(entries, des)
		}
	}
	return entries, nil
}

func compareEntries(a, b DirEntry) int { return strings.Compare(a.Name(), b.Name()) }

// mergeSorted returns the union of the name-sorted lists a and b as a new
// name-sorted slice, never nil. An entry of a shadows an entry of b with the
// same name, and of equal names within one list the first wins.
func mergeSorted(a, b []DirEntry) []DirEntry {
	out := make([]DirEntry, 0, len(a)+len(b))
	emit := func(e DirEntry) {
		if n := len(out); n > 0 && out[n-1].Name() == e.Name() {
			return
		}
		out = append(out, e)
	}
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if compareEntries(a[i], b[j]) <= 0 {
			emit(a[i])
			i++
		} else {
			emit(b[j])
			j++
		}
	}
	for ; i < len(a); i++ {
		emit(a[i])
	}
	for ; j < len(b); j++ {
		emit(b[j])
	}
	return out
}

// Sub returns a union of the sub-trees rooted at dir in every layer in which
// dir is a directory; the returned FS is itself a union. A layer holding dir
// as a file hides dir in later layers, so Sub then fails with ErrNotExist if
// no earlier layer had it as a directory. It also fails if dir is invalid.
func (u *unionFS) Sub(dir string) (iofs.FS, error) {
	if err := u.validate("sub", dir); err != nil {
		return nil, err
	}
	if dir == "." {
		return u, nil
	}
	subs := make([]FS, 0, len(u.layers))
layers:
	for _, l := range u.layers {
		info, err := l.StatContext(noCtx, dir)
		switch {
		case err == nil:
		case !errors.Is(err, ErrNotExist):
			return nil, err
		default:
			stop, serr := shadowed(noCtx, l, dir)
			if serr != nil {
				return nil, serr
			}
			if stop {
				break layers
			}
			continue
		}
		if !info.IsDir() {
			break layers
		}
		sub, err := Sub(l, dir)
		if err != nil {
			return nil, err
		}
		subs = append(subs, sub)
	}
	if len(subs) == 0 {
		return nil, &PathError{Op: "sub", Path: dir, Err: ErrNotExist}
	}
	return &unionFS{layers: subs}, nil
}

// unionDir is the merged directory file returned by Open.
type unionDir struct {
	dirNoSeek
	fsys    *unionFS
	name    string
	first   File // nil for the synthesized empty root
	info    FileInfo
	entries []DirEntry
	loaded  bool
	off     int
	closed  bool
}

func (d *unionDir) Stat() (FileInfo, error) {
	if d.closed {
		return nil, &PathError{Op: "stat", Path: d.name, Err: ErrClosed}
	}
	return d.info, nil
}

func (d *unionDir) Read(p []byte) (int, error) { return d.ReadContext(noCtx, p) }

func (d *unionDir) ReadContext(ctx context.Context, _ []byte) (int, error) {
	if err := checkCtx(ctx, "read", d.name); err != nil {
		return 0, err
	}
	if d.closed {
		return 0, &PathError{Op: "read", Path: d.name, Err: ErrClosed}
	}
	return 0, &PathError{Op: "read", Path: d.name, Err: errIsDir}
}

func (d *unionDir) Close() error {
	if d.closed {
		return &PathError{Op: "close", Path: d.name, Err: ErrClosed}
	}
	d.closed = true
	if d.first != nil {
		return d.first.Close()
	}
	return nil
}

func (d *unionDir) ReadDir(n int) ([]DirEntry, error) { return d.ReadDirContext(noCtx, n) }

// ReadDirContext implements File. ctx covers the merge of the layers on the
// first call.
func (d *unionDir) ReadDirContext(ctx context.Context, n int) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", d.name); err != nil {
		return nil, err
	}
	if d.closed {
		return nil, &PathError{Op: "readdir", Path: d.name, Err: ErrClosed}
	}
	if !d.loaded {
		if len(d.fsys.layers) > 0 {
			es, err := d.fsys.mergeEntries(ctx, d.name)
			if err != nil {
				return nil, err
			}
			d.entries = es
		}
		d.loaded = true
	}
	rest := d.entries[d.off:]
	if n <= 0 {
		d.off = len(d.entries)
		return slices.Clone(rest), nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	if n > len(rest) {
		n = len(rest)
	}
	d.off += n
	return slices.Clone(rest[:n]), nil
}

// emptyRootInfo describes the root of a union with no layers.
type emptyRootInfo struct{}

func (emptyRootInfo) Name() string       { return "." }
func (emptyRootInfo) Size() int64        { return 0 }
func (emptyRootInfo) Mode() FileMode     { return ModeDir | 0o555 }
func (emptyRootInfo) ModTime() time.Time { return time.Time{} }
func (emptyRootInfo) IsDir() bool        { return true }
func (emptyRootInfo) Sys() any           { return nil }
