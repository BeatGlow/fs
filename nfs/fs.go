package nfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	v3 "github.com/BeatGlow/fs/nfs/internal/v3"
	v4 "github.com/BeatGlow/fs/nfs/internal/v4"
)

// Limits on resolving one path. The server controls symlink targets, so
// without them a handful of links could keep one Open walking for long.
const (
	maxSymlinks    = 40   // symbolic links followed
	maxLinkTarget  = 4096 // bytes in one READLINK target
	maxResolveWalk = 4096 // path components looked at, links expanded
)

// Attr holds the attributes the server reported for a file.
// [io/fs.FileInfo.Sys] returns a *Attr.
type Attr = proto.Attr

// FileType is the kind of object an [Attr] describes.
type FileType = proto.FileType

// File types.
const (
	TypeOther   = proto.TypeOther
	TypeRegular = proto.TypeRegular
	TypeDir     = proto.TypeDir
	TypeSymlink = proto.TypeSymlink
)

var (
	errEscape   = fmt.Errorf("%w: symbolic link leaves the file system root", gofs.ErrInvalid)
	errTooMany  = fmt.Errorf("%w: too many symbolic links", gofs.ErrInvalid)
	errLongLink = fmt.Errorf("%w: symbolic link target too long", gofs.ErrInvalid)
	errLongWalk = fmt.Errorf("%w: path too long after expanding symbolic links", gofs.ErrInvalid)
	errNotDir   = fmt.Errorf("%w: not a directory", gofs.ErrInvalid)
	errIsDir    = fmt.Errorf("%w: is a directory", gofs.ErrInvalid)
	errNotRegul = fmt.Errorf("%w: not a regular file or directory", gofs.ErrInvalid)
	errBigFile  = fmt.Errorf("nfs: %w", fs.ErrFileTooLarge)
)

// core is the state shared by an [FS] and its Sub views.
type core struct {
	b      proto.Backend
	opts   Options
	export string // cleaned absolute export path

	rootFSID [2]uint64 // file system ID of the export root

	// pseudoRoot is set when the file system was opened at the root of an
	// NFSv4 server (export "/"). That root is the server's pseudo-fs or an
	// export of its own, and either way the first export below it is
	// entered through a LOOKUP whose permission check can depend on the
	// client's source port.
	pseudoRoot bool

	ctx    context.Context //nolint:containedctx // cancelled by Close to stop in-flight calls
	cancel context.CancelFunc
	closed atomic.Bool
	once   sync.Once
	slots  chan struct{} // MaxOpenFiles semaphore

	dirLimits dirLimits

	// state is the connection state reporter; nil when no state function
	// was given.
	state *statex.Reporter
}

// dirLimits bounds one directory listing; see maxDirEntries.
type dirLimits struct{ entries, pages int }

// FS is a read-only NFS file system. It implements [io/fs.FS],
// [io/fs.ReadFileFS], [io/fs.ReadDirFS], [io/fs.StatFS] and [io/fs.SubFS], and
// the [github.com/BeatGlow/fs] interfaces on top of them. All methods are safe
// for concurrent use.
type FS struct {
	c    *core
	root proto.Entry

	// rel is the export-relative path of the root of this view; empty for
	// the export itself.
	rel []string
	sub bool // a Sub view: Close does nothing
}

var (
	_ fs.FS           = (*FS)(nil)
	_ fs.TypedStatFS  = (*FS)(nil)
	_ fs.File         = (*File)(nil)
	_ gofs.ReadFileFS = (*FS)(nil)
	_ gofs.ReadDirFS  = (*FS)(nil)
	_ gofs.StatFS     = (*FS)(nil)
	_ gofs.SubFS      = (*FS)(nil)
	_ fs.Pinger       = (*FS)(nil)
)

// Dial connects to the NFS server named by rawURL and mounts its export. The
// URL has the form accepted by [github.com/BeatGlow/fs.Open] (see the package
// documentation): "nfs://host[:port]/export[?param=value...]". It tries the
// versions of [WithVersions] (default 4.2, 4.1, 4.0, 3) in order and uses the
// first one the server supports.
//
// opts mix the root package's options ([github.com/BeatGlow/fs.WithLogger],
// [github.com/BeatGlow/fs.WithCredentials]) with this package's [Option]
// values. Dial treats them as [github.com/BeatGlow/fs.Open] does: URL
// parameters first, then options in order, and an option for another kind of
// file system fails with [github.com/BeatGlow/fs.ErrOptionKind].
//
// With [github.com/BeatGlow/fs.WithAddress] the connection goes to that address
// (with the URL's port) instead of the resolved URL host, through a custom
// Dialer too.
//
// ctx bounds connecting only. Call [FS.Close] to release the connection.
func Dial(ctx context.Context, rawURL string, opts ...fs.OpenOption) (*FS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never echo the URL
		}
		return nil, fmt.Errorf("nfs: parse URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "nfs") {
		return nil, fmt.Errorf("nfs: URL scheme %q, want nfs", u.Scheme)
	}
	cfg, err := fs.NewOpenConfig("nfs", opts...)
	if err != nil {
		return nil, err
	}
	return openConfig(ctx, u, cfg, nil)
}

// dialOptions is [Dial] with the options already collected.
func dialOptions(ctx context.Context, addr, export string, opts *Options) (*FS, error) {
	o, err := opts.resolved()
	if err != nil {
		return nil, err
	}
	hostport, err := withPort(addr)
	if err != nil {
		return nil, err
	}
	o.state.Set(fs.StateConnecting, nil)
	f, err := dialResolved(ctx, hostport, export, o)
	if err != nil {
		// The sequence ends with StateClosed although no FS is returned.
		o.state.Set(failState(err), err)
		o.state.Close()
		return nil, err
	}
	o.state.Set(fs.StateConnected, nil)
	return f, nil
}

// failState is the state a failed dial reports. An error that only shows the
// server answered (a missing export) or fits no class means the file system
// could not be opened, so it is unreachable too.
func failState(err error) fs.State {
	if s, ok := statex.StateOf(err); ok && s != fs.StateConnected {
		return s
	}
	return fs.StateUnreachable
}

// connHook returns the [proto.Config.OnConn] function that maps the events
// of a backend's transport to states, or nil when r is nil. A reconnect
// that fails with ErrStateLost-style state loss is a file error, not a
// connection state, so it never comes through here.
func connHook(r *statex.Reporter) func(proto.ConnEvent, error) {
	if r == nil {
		return nil
	}
	return func(ev proto.ConnEvent, err error) {
		switch ev {
		case proto.ConnReconnecting:
			r.Set(fs.StateReconnecting, err)
		case proto.ConnRestored:
			r.Set(fs.StateConnected, nil)
		case proto.ConnGaveUp:
			r.Set(failState(err), err)
		}
	}
}

// dialResolved tries the versions in order with resolved options.
func dialResolved(ctx context.Context, hostport, export string, o Options) (*FS, error) {
	export = path.Clean("/" + export)
	dial := o.dialBackend
	if dial == nil {
		dial = dialVersion
	}
	cfg := o.config(hostport, export)
	var unsupported []error
	for _, version := range o.Versions {
		b, err := dial(ctx, cfg, version)
		if err == nil {
			return newFS(b, o, export)
		}
		if !errors.Is(err, proto.ErrVersionUnsupported) {
			err = fmt.Errorf("nfs: dial %s%s: %w", hostport, export, err)
			if entryRefused(&o, err) {
				err = &insecurePortError{err}
			}
			return nil, err
		}
		unsupported = append(unsupported, err)
	}
	return nil, fmt.Errorf("nfs: %s offers none of the versions %v: %w", hostport, o.Versions, errors.Join(unsupported...))
}

// dialVersion opens the backend for version: NFSv3 for "3", NFSv4 otherwise.
func dialVersion(ctx context.Context, cfg proto.Config, version string) (proto.Backend, error) {
	if version == "3" {
		return v3.Dial(ctx, cfg, version)
	}
	return v4.Dial(ctx, cfg, version)
}

func withPort(addr string) (string, error) {
	if addr == "" {
		return "", errors.New("nfs: empty server address")
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr, nil
	}
	host := strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")
	return net.JoinHostPort(host, DefaultPort), nil
}

func newFS(b proto.Backend, o Options, export string) (*FS, error) {
	root, err := b.Root(context.Background())
	if err != nil {
		_ = b.Close(context.Background())
		return nil, fmt.Errorf("nfs: root: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &core{b: b, opts: o, state: o.state, rootFSID: root.Attr.FSID, export: export, pseudoRoot: export == "/" && b.Version() != "3", ctx: ctx, cancel: cancel, slots: make(chan struct{}, o.MaxOpenFiles),
		dirLimits: dirLimits{entries: maxDirEntries, pages: maxDirPages}}
	return &FS{c: c, root: root}, nil
}

// Type returns "nfs".
func (f *FS) Type() string { return "nfs" }

// Version returns the protocol version in use, for example "4.1".
func (f *FS) Version() string { return f.c.b.Version() }

// Close closes the connection. It is safe to call more than once; later
// calls on the FS, its views and its open files fail with
// [io/fs.ErrClosed]. Closing a view made by [FS.Sub] does nothing.
func (f *FS) Close() error {
	if f.sub {
		return nil
	}
	f.c.once.Do(func() {
		f.c.closed.Store(true)
		f.c.cancel()
		_ = f.c.b.Close(context.Background())
		f.c.state.Close()
	})
	return nil
}

// Ping makes one NULL call (procedure 0 of NFSv3 or NFSv4) on the current
// connection and returns its error. It takes the path of any other call, so
// a broken connection is replaced first. The whole Ping, a reconnect
// included, waits at most [Options.CallTimeout] (?timeout=, default 30s) or
// until ctx ends, whichever is sooner; a nil ctx means no cancellation
// beyond that. On a closed file system the error matches [io/fs.ErrClosed]. The outcome is reported to the function given to
// [github.com/BeatGlow/fs.WithStateFunc]; an unchanged state is not reported
// again.
func (f *FS) Ping(ctx context.Context) error {
	ctx, done, err := f.c.begin(ctx, "ping", ".")
	if err != nil {
		return err
	}
	defer done()
	callCtx, cancel := context.WithTimeout(ctx, f.c.opts.CallTimeout)
	defer cancel()
	// Observe gets ctx, not callCtx: running out of CallTimeout means the
	// server did not answer, which is a state change.
	if err := f.c.b.Ping(callCtx); err != nil {
		err = f.c.pathError("ping", ".", err)
		f.c.state.Observe(ctx, err)
		return err
	}
	f.c.state.Observe(ctx, nil)
	return nil
}

// acquire waits for a free open-file slot.
func (c *core) acquire(ctx context.Context) error {
	select {
	case c.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		if c.closed.Load() {
			return gofs.ErrClosed
		}
		return ctx.Err()
	}
}

// begin prepares one operation. The returned context ends when ctx ends or
// the file system is closed; a nil ctx means no cancellation of its own. It
// fails without doing work when the file system is closed or ctx is done.
func (c *core) begin(ctx context.Context, op, name string) (context.Context, context.CancelFunc, error) {
	if c.closed.Load() {
		return nil, nil, &gofs.PathError{Op: op, Path: name, Err: gofs.ErrClosed}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, &gofs.PathError{Op: op, Path: name, Err: err}
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	return ctx, func() { stop(); cancel() }, nil
}

func (c *core) release() { <-c.slots }

// resolved is the outcome of resolving a path.
type resolved struct {
	entry proto.Entry
	rel   []string // export-relative path of entry, symlinks expanded

	// crossed is set when entry is the first directory of another file
	// system below the pseudo-root; see [core.markEntry].
	crossed bool
}

// inPseudoRoot reports whether dir is on the file system of the root of a
// file system opened at a server's root. The attributes of the root are all
// the client knows about the pseudo-fs: its fsid. A directory with that fsid
// is still in the pseudo-fs (or in the export at "/"), so a permission
// refusal on the way to its child is a refusal to enter another export.
func (c *core) inPseudoRoot(dir proto.Entry) bool {
	return c.pseudoRoot && dir.Attr.FSID == c.rootFSID
}

// markEntry marks err, a permission refusal from an operation on a directory
// below the pseudo-root, as the step into an export when crossed says that
// the directory is the first one of its file system. pathError then adds
// [ErrInsecurePort] unless [Options.PrivilegedPort] is set.
func (c *core) markEntry(err error, crossed bool) error {
	var se *proto.StatusError
	if crossed && errors.As(err, &se) && se.Is(gofs.ErrPermission) {
		se.Entry = true
	}
	return err
}

// resolve walks name from the root of the view, following symlinks.
func (f *FS) resolve(ctx context.Context, name string) (resolved, error) {
	if !gofs.ValidPath(name) {
		return resolved{}, gofs.ErrInvalid
	}
	stack := []proto.Entry{f.root}
	var todo []string
	if name != "." {
		todo = strings.Split(name, "/")
	}
	hops, walked := 0, 0
	for len(todo) > 0 {
		if walked += min(len(todo), 1); walked > maxResolveWalk {
			return resolved{}, errLongWalk
		}
		if todo[0] == ".." {
			if len(stack) == 1 {
				return resolved{}, errEscape
			}
			stack, todo = stack[:len(stack)-1], todo[1:]
			continue
		}
		n := 1
		for n < len(todo) && todo[n] != ".." {
			n++
		}
		if walked += n - 1; walked > maxResolveWalk {
			return resolved{}, errLongWalk
		}
		ents, err := f.c.b.LookupPath(ctx, stack[len(stack)-1].Handle, todo[:n])
		if err != nil {
			// The names looked up so far are in ents, so the one that failed
			// is a child of the last of them, or of the top of the stack.
			parent := stack[len(stack)-1]
			if len(ents) > 0 {
				parent = ents[len(ents)-1]
			}
			err = f.c.markEntry(err, f.c.inPseudoRoot(parent))
		}
		link := slices.IndexFunc(ents, func(e proto.Entry) bool { return e.Attr.Type == proto.TypeSymlink })
		if link < 0 {
			if err != nil {
				return resolved{}, err
			}
			stack, todo = append(stack, ents...), todo[n:]
			continue
		}
		// The server stops at the link (the next LOOKUP fails), so the
		// error, if any, is about the component behind it.
		stack = append(stack, ents[:link]...)
		if hops++; hops > maxSymlinks {
			return resolved{}, errTooMany
		}
		target, err := f.c.b.ReadLink(ctx, ents[link].Handle)
		if err != nil {
			return resolved{}, err
		}
		if len(target) > maxLinkTarget {
			return resolved{}, errLongLink
		}
		rest := todo[link+1:]
		expanded, abs, err := f.expandTarget(target)
		if err != nil {
			return resolved{}, err
		}
		if abs {
			stack = stack[:1]
		}
		todo = slices.Concat(expanded, rest)
	}
	rel := slices.Clone(f.rel)
	for _, e := range stack[1:] {
		rel = append(rel, e.Name)
	}
	crossed := len(stack) >= 2 && f.c.inPseudoRoot(stack[len(stack)-2]) && stack[len(stack)-1].Attr.FSID != f.c.rootFSID
	return resolved{entry: stack[len(stack)-1], rel: rel, crossed: crossed}, nil
}

// expandTarget turns a symlink target into path elements. For an absolute
// target it reports abs and returns the elements relative to the view root;
// a target outside the export, or outside the view, is an escape.
func (f *FS) expandTarget(target string) (elems []string, abs bool, err error) {
	if target == "" {
		return nil, false, fmt.Errorf("%w: empty symbolic link", gofs.ErrInvalid)
	}
	clean := func(p string) []string {
		var out []string
		for _, e := range strings.Split(p, "/") {
			if e != "" && e != "." {
				out = append(out, e)
			}
		}
		return out
	}
	if !strings.HasPrefix(target, "/") {
		return clean(target), false, nil
	}
	elems = clean(target)
	exp := clean(f.c.export)
	if !hasPrefix(elems, exp) {
		return nil, true, errEscape
	}
	elems = elems[len(exp):]
	// Resolve ".." lexically so that the prefix check sees the real place.
	var norm []string
	for _, e := range elems {
		if e == ".." {
			if len(norm) == 0 {
				return nil, true, errEscape
			}
			norm = norm[:len(norm)-1]
			continue
		}
		norm = append(norm, e)
	}
	if !hasPrefix(norm, f.rel) {
		return nil, true, errEscape
	}
	return norm[len(f.rel):], true, nil
}

func hasPrefix(s, prefix []string) bool {
	return len(s) >= len(prefix) && slices.Equal(s[:len(prefix)], prefix)
}

// Stat returns the file info of name, following symlinks.
func (f *FS) Stat(name string) (gofs.FileInfo, error) { return f.StatContext(nil, name) } //nolint:staticcheck // nil means no cancellation

// StatContext is like [FS.Stat] and honours ctx.
func (f *FS) StatContext(ctx context.Context, name string) (gofs.FileInfo, error) {
	ctx, done, err := f.c.begin(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	defer done()
	r, err := f.resolve(ctx, name)
	if err != nil {
		return nil, f.c.pathError("stat", name, err)
	}
	attr := r.entry.Attr
	if len(r.rel) == len(f.rel) { // the root: refresh its attributes
		if attr, err = f.c.b.GetAttr(ctx, r.entry.Handle); err != nil {
			return nil, f.c.pathError("stat", name, err)
		}
	}
	return f.c.newInfo(baseName(name), attr), nil
}

// StatTyped is like [FS.Stat] but also reports the file system type, "nfs".
func (f *FS) StatTyped(name string) (fs.TypedFileInfo, error) {
	return f.StatTypedContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatTypedContext is like [FS.StatTyped] and honours ctx.
func (f *FS) StatTypedContext(ctx context.Context, name string) (fs.TypedFileInfo, error) {
	fi, err := f.StatContext(ctx, name)
	if err != nil {
		return nil, err
	}
	return fs.WithFSType(fi, f.Type()), nil
}

func baseName(name string) string {
	if name == "." {
		return "."
	}
	return path.Base(name)
}

// Open opens a regular file or directory. It implements [io/fs.FS]; the
// dynamic type of the file is [*File].
func (f *FS) Open(name string) (gofs.File, error) {
	file, err := f.OpenContext(nil, name) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	return file, nil
}

// OpenContext is like [FS.Open] and honours ctx while resolving and opening.
// The file itself outlives ctx.
func (f *FS) OpenContext(ctx context.Context, name string) (fs.File, error) {
	ctx, done, err := f.c.begin(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	defer done()
	r, err := f.resolve(ctx, name)
	if err != nil {
		return nil, f.c.pathError("open", name, err)
	}
	e := r.entry
	if len(r.rel) == len(f.rel) {
		if e.Attr, err = f.c.b.GetAttr(ctx, e.Handle); err != nil {
			return nil, f.c.pathError("open", name, err)
		}
	}
	file := &File{c: f.c, name: name, entry: e, crossed: r.crossed, info: f.c.newInfo(baseName(name), e.Attr)}
	switch e.Attr.Type {
	case proto.TypeDir:
		file.dir = &dirState{}
		return file, nil
	case proto.TypeRegular:
		if err := f.c.acquire(ctx); err != nil {
			return nil, f.c.pathError("open", name, err)
		}
		of, err := f.c.b.Open(ctx, e.Handle)
		if err != nil {
			f.c.release()
			return nil, f.c.pathError("open", name, f.c.markEntry(err, r.crossed))
		}
		file.of = of
		file.ra.init(f.c, of, e.Attr.Size)
		return file, nil
	default:
		return nil, &gofs.PathError{Op: "open", Path: name, Err: errNotRegul}
	}
}

// ReadFile returns the contents of the named file.
func (f *FS) ReadFile(name string) ([]byte, error) { return f.ReadFileContext(nil, name) } //nolint:staticcheck // nil means no cancellation

// ReadFileContext is like [FS.ReadFile] and honours ctx.
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	ctx, done, err := f.c.begin(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	defer done()
	r, err := f.resolve(ctx, name)
	if err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	switch r.entry.Attr.Type {
	case proto.TypeRegular:
	case proto.TypeDir:
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errIsDir}
	default:
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errNotRegul}
	}
	// Whole-file reads try the stateless path first: no OPEN, no CLOSE and
	// no open-file slot. A server that refuses the anonymous stateid gets
	// the stateful path.
	data, err := readAll(ctx, anonReader{b: f.c.b, h: r.entry.Handle}, r.entry.Attr.Size, int(f.c.b.MaxRead()), f.c.opts.MaxReadFile)
	if err == nil {
		return data, nil
	}
	if !refusedAnonymous(err) {
		return nil, f.c.pathError("readfile", name, err)
	}
	if err := f.c.acquire(ctx); err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	defer f.c.release()
	of, err := f.c.b.Open(ctx, r.entry.Handle)
	if err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	defer of.Close(context.Background()) //nolint:errcheck // read-only, nothing to flush
	data, err = readAll(ctx, of, r.entry.Attr.Size, int(f.c.b.MaxRead()), f.c.opts.MaxReadFile)
	if err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	return data, nil
}

// anonReader reads with the backend's stateless Read.
type anonReader struct {
	b proto.Backend
	h proto.Handle
}

func (a anonReader) ReadAt(ctx context.Context, p []byte, off int64) (int, bool, error) {
	n := 0
	for n < len(p) {
		data, eof, err := a.b.Read(ctx, a.h, uint64(off)+uint64(n), uint32(min(len(p)-n, int(a.b.MaxRead())))) //nolint:gosec // bounded by MaxRead, off >= 0
		if err != nil {
			return n, false, err
		}
		n += copy(p[n:], data)
		if eof {
			return n, true, nil
		}
		if len(data) == 0 {
			return n, false, io.ErrNoProgress
		}
	}
	return n, false, nil
}

func (anonReader) Close(context.Context) error { return nil }

// refusedAnonymous reports whether err may mean that the server wants a
// real open for this file, as opposed to a missing file, a bad handle or a
// cancelled call.
func refusedAnonymous(err error) bool {
	var se *proto.StatusError
	if !errors.As(err, &se) {
		return false
	}
	return !errors.Is(err, gofs.ErrNotExist) && !errors.Is(err, gofs.ErrInvalid)
}

// readFileSlack is how far past the size reported by the server readAll goes
// before it gives up, for a file that grows while it is read.
const readFileSlack = 1 << 20

// readLimit returns the most bytes readAll accepts for a file the server
// reported as size bytes long, given the Options.MaxReadFile cap.
func readLimit(size uint64, maxFile int64) int64 {
	if size >= uint64(maxFile) { //nolint:gosec // maxFile is positive after resolved
		return maxFile
	}
	return int64(min(size+readFileSlack, uint64(maxFile))) //nolint:gosec // below maxFile, an int64
}

// readAll reads of to the end. size is only a hint: it comes from the
// server, so the buffer grows with the data that arrives, and a file that
// yields more than size plus readFileSlack bytes, or more than maxFile,
// fails with errBigFile.
func readAll(ctx context.Context, of proto.OpenFile, size uint64, chunk int, maxFile int64) ([]byte, error) {
	chunk = max(chunk, 4096)
	limit := readLimit(size, maxFile)
	buf := make([]byte, 0, int(min(limit, 1<<20))+1)
	for {
		// Ask for one byte more than the limit is worth: seeing it is the proof
		// that the file is too big, and nothing larger is ever buffered.
		want := int(min(int64(chunk), limit+1-int64(len(buf))))
		buf = slices.Grow(buf, want)
		n, eof, err := of.ReadAt(ctx, buf[len(buf):len(buf)+want], int64(len(buf)))
		buf = buf[:len(buf)+n]
		if err != nil {
			return nil, err
		}
		if int64(len(buf)) > limit {
			return nil, errBigFile
		}
		if eof {
			return buf, nil
		}
		if n == 0 {
			return nil, io.ErrNoProgress
		}
	}
}

// ReadDir reads the named directory and returns its entries sorted by
// file name.
func (f *FS) ReadDir(name string) ([]gofs.DirEntry, error) { return f.ReadDirContext(nil, name) } //nolint:staticcheck // nil means no cancellation

// ReadDirContext is like [FS.ReadDir] and honours ctx.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]gofs.DirEntry, error) {
	d, err := f.OpenContext(ctx, name)
	if err != nil {
		var pe *gofs.PathError
		if errors.As(err, &pe) {
			return nil, &gofs.PathError{Op: "readdir", Path: pe.Path, Err: pe.Err}
		}
		return nil, err
	}
	defer d.Close() //nolint:errcheck // read-only
	ents, err := d.ReadDirContext(ctx, -1)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(ents, func(a, b gofs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return ents, nil
}

// Sub returns a view of the file system rooted at dir. The view shares the
// connection with f, confines symlinks to dir, and closing it does nothing:
// close f instead. The returned value is an [*FS].
func (f *FS) Sub(dir string) (gofs.FS, error) {
	return f.subFS(dir)
}

func (f *FS) subFS(dir string) (*FS, error) {
	ctx, done, err := f.c.begin(nil, "sub", dir) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	defer done()
	if !gofs.ValidPath(dir) {
		return nil, &gofs.PathError{Op: "sub", Path: dir, Err: gofs.ErrInvalid}
	}
	if dir == "." {
		return &FS{c: f.c, root: f.root, rel: f.rel, sub: true}, nil
	}
	r, err := f.resolve(ctx, dir)
	if err != nil {
		return nil, f.c.pathError("sub", dir, err)
	}
	if r.entry.Attr.Type != proto.TypeDir {
		return nil, &gofs.PathError{Op: "sub", Path: dir, Err: errNotDir}
	}
	return &FS{c: f.c, root: r.entry, rel: r.rel, sub: true}, nil
}
