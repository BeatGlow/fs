package sftp

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/BeatGlow/fs/sftp/internal/client"
	"github.com/BeatGlow/fs/sftp/internal/wire"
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
//
// A run of plain components is checked with one LSTAT each, all sent at once
// (see lstatBatch), so a path seven directories deep costs one round trip
// instead of seven. The answers are used in order, exactly as if they had
// been asked one by one; at the first symbolic link the rest of the run is
// cancelled and its answers, which the server resolved through the link, are
// never looked at.
func (f *FS) resolve(ctx context.Context, cl *client.Client, name string) (resolution, error) {
	if !fs.ValidPath(name) {
		return resolution{}, fs.ErrInvalid
	}
	var todo []string
	if name != "." {
		todo = strings.Split(name, "/")
	}
	w := walker{f: f, cl: cl, todo: todo}
	for len(w.todo) > 0 {
		if err := w.step(ctx); err != nil {
			return resolution{}, err
		}
	}
	abs := f.join(w.stack)
	if !w.have {
		a, err := cl.LStat(ctx, abs)
		if err != nil {
			return resolution{}, err
		}
		w.last = a
	}
	return resolution{real: abs, attrs: w.last}, nil
}

// walker is the state of one resolve.
type walker struct {
	f     *FS
	cl    *client.Client
	todo  []string // components still to walk
	stack []string // components kept so far, relative to the root
	last  wire.Attrs
	have  bool // last holds the attributes of stack
	hops  int
	steps int
}

// tick counts one component against maxResolveSteps.
func (w *walker) tick() error {
	if w.steps++; w.steps > maxResolveSteps {
		return errLoop
	}
	return nil
}

// step consumes "." and ".." components, or one run of plain ones.
func (w *walker) step(ctx context.Context) error {
	if err := w.tick(); err != nil {
		return err
	}
	switch w.todo[0] {
	case "", ".":
		w.todo = w.todo[1:]
		return nil
	case "..":
		if len(w.stack) == 0 {
			return errEscape
		}
		w.stack = w.stack[:len(w.stack)-1]
		w.todo = w.todo[1:]
		w.have = false
		return nil
	}
	run := plainRun(w.todo)
	b := startLStats(ctx, w.cl, w.f, w.stack, run)
	defer b.stop()
	for i, c := range run {
		if i > 0 {
			if err := w.tick(); err != nil {
				return err
			}
		}
		a, err := b.get(i)
		w.todo = w.todo[1:]
		if err != nil {
			return err
		}
		if a.IsSymlink() {
			return w.follow(ctx, w.f.join(append(slices.Clip(w.stack), c)))
		}
		if len(w.todo) > 0 && a.HasPerm() && !a.IsDir() {
			return errNotDir
		}
		w.stack = append(w.stack, c)
		w.last, w.have = a, true
	}
	return nil
}

// follow reads the symbolic link at the server path cand and puts its target
// in front of the components still to walk.
func (w *walker) follow(ctx context.Context, cand string) error {
	if w.hops++; w.hops > maxLinkHops {
		return errLoop
	}
	target, err := w.cl.ReadLink(ctx, cand)
	if err != nil {
		return err
	}
	elems, abs, err := w.f.expandTarget(target)
	if err != nil {
		return err
	}
	if abs {
		w.stack = w.stack[:0]
	}
	w.todo = slices.Concat(elems, w.todo)
	w.have = false
	return nil
}

// plainRun returns the leading components of todo that are neither "", "."
// nor "..", at most lstatFanout of them.
func plainRun(todo []string) []string {
	n := 0
	for n < len(todo) && n < lstatFanout {
		if c := todo[n]; c == "" || c == "." || c == ".." {
			break
		}
		n++
	}
	return todo[:n]
}

type lstatResult struct {
	attrs wire.Attrs
	err   error
}

// lstatBatch is a set of LSTATs in flight, one per prefix of a run.
type lstatBatch struct {
	res    []chan lstatResult
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// startLStats sends an LSTAT for stack+run[:i+1], for every i, without
// waiting for any answer. A run of one is asked directly.
func startLStats(ctx context.Context, cl *client.Client, f *FS, stack, run []string) *lstatBatch {
	ctx, cancel := context.WithCancel(ctx)
	b := &lstatBatch{res: make([]chan lstatResult, len(run)), cancel: cancel}
	for i := range run {
		ch := make(chan lstatResult, 1)
		b.res[i] = ch
		p := f.join(slices.Concat(stack, run[:i+1]))
		if len(run) == 1 {
			a, err := cl.LStat(ctx, p)
			ch <- lstatResult{a, err}
			break
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			a, err := cl.LStat(ctx, p)
			ch <- lstatResult{a, err}
		}()
	}
	return b
}

// get waits for the answer for run[i].
func (b *lstatBatch) get(i int) (wire.Attrs, error) {
	r := <-b.res[i]
	return r.attrs, r.err
}

// stop cancels the LSTATs still waiting and waits for their goroutines. A
// cancelled request keeps its in-flight slot until the server answers it.
func (b *lstatBatch) stop() {
	b.cancel()
	b.wg.Wait()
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
