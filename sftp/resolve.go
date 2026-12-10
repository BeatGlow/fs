package sftp

import (
	"context"
	"io/fs"
	"slices"
	"strings"

	"github.com/beatglow/fs/sftp/internal/client"
	"github.com/beatglow/fs/sftp/internal/wire"
)

// Limits on resolving one path. The server controls the targets of symbolic
// links, so every loop here is bounded.
const (
	maxLinkHops     = 40
	maxResolveSteps = 4096
	maxLinkTarget   = 4096
)

// resolution is the outcome of resolving a name.
type resolution struct {
	real  string     // server path with every symbolic link expanded
	attrs wire.Attrs // attributes of real, from LSTAT
}

// resolve walks name from the root of the view, following symbolic links
// with LSTAT and READLINK. The walk stays inside the root: a ".." or an
// absolute target that would leave it is an error. real is made of the
// elements the walk kept, never of the server's own canonicalization, so a
// hostile link cannot lead the later request out of the root.
func (f *FS) resolve(ctx context.Context, cl *client.Client, name string) (resolution, error) {
	if !fs.ValidPath(name) {
		return resolution{}, fs.ErrInvalid
	}
	var todo, stack []string
	if name != "." {
		todo = strings.Split(name, "/")
	}
	var last wire.Attrs
	have := false
	hops := 0
	for steps := 0; len(todo) > 0; steps++ {
		if steps > maxResolveSteps {
			return resolution{}, errLoop
		}
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return resolution{}, errEscape
			}
			stack = stack[:len(stack)-1]
			have = false
			continue
		}
		cand := f.join(append(slices.Clip(stack), c))
		a, err := cl.LStat(ctx, cand)
		if err != nil {
			return resolution{}, err
		}
		if a.IsSymlink() {
			if hops++; hops > maxLinkHops {
				return resolution{}, errLoop
			}
			target, err := cl.ReadLink(ctx, cand)
			if err != nil {
				return resolution{}, err
			}
			elems, abs, err := f.expandTarget(target)
			if err != nil {
				return resolution{}, err
			}
			if abs {
				stack = stack[:0]
			}
			todo = slices.Concat(elems, todo)
			have = false
			continue
		}
		if len(todo) > 0 && a.HasPerm() && !a.IsDir() {
			return resolution{}, errNotDir
		}
		stack = append(stack, c)
		last, have = a, true
	}
	abs := f.join(stack)
	if !have {
		a, err := cl.LStat(ctx, abs)
		if err != nil {
			return resolution{}, err
		}
		last = a
	}
	return resolution{real: abs, attrs: last}, nil
}

// expandTarget turns a symbolic link target into path elements. For an
// absolute target it reports abs and returns the elements relative to the
// root of the view; a target outside the root is an escape.
func (f *FS) expandTarget(target string) (elems []string, abs bool, err error) {
	if target == "" || len(target) > maxLinkTarget || strings.ContainsRune(target, 0) {
		return nil, false, errBadLink
	}
	if !strings.HasPrefix(target, "/") {
		return strings.Split(target, "/"), false, nil
	}
	rel := cleanAbs(target)
	switch {
	case f.root == "/":
	case rel == f.root:
		rel = ""
	case strings.HasPrefix(rel, f.root+"/"):
		rel = rel[len(f.root)+1:]
	default:
		return nil, true, errEscape
	}
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		return nil, true, nil
	}
	return strings.Split(rel, "/"), true, nil
}

// cleanAbs cleans an absolute path lexically.
func cleanAbs(p string) string {
	var out []string
	for _, e := range strings.Split(p, "/") {
		switch e {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, e)
		}
	}
	return "/" + strings.Join(out, "/")
}
