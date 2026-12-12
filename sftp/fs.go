package sftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"log/slog"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/sftp/internal/client"
	"github.com/BeatGlow/fs/sftp/internal/session"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

const (
	// maxRetries is how many times one operation runs again on a new
	// connection after the old one died.
	maxRetries = 3

	// maxTimeouts is how many timeouts in a row tear the connection down.
	maxTimeouts = 2

	// lstatFanout bounds the LSTAT requests a listing sends at once when
	// the server leaves attributes out of its READDIR replies.
	lstatFanout = 32

	// readFileChunk is the size of one ReadAt of ReadFile.
	readFileChunk = 4 << 20

	// readFilePrealloc caps the buffer ReadFile allocates before any data
	// arrives, since the file size it is based on comes from the server.
	readFilePrealloc = 16 << 20

	// closeTimeout bounds the CLOSE of a handle.
	closeTimeout = 5 * time.Second
)

// core is the state shared by an FS and its views and files.
type core struct {
	opts Options
	log  logx.Logger
	sess *session.Session

	// state reports connection state changes; nil when the application
	// passed no fs.WithStateFunc.
	state *statex.Reporter

	ctx    context.Context //nolint:containedctx // cancelled by Close to stop in-flight calls
	cancel context.CancelFunc
	closed atomic.Bool
	once   sync.Once

	slots    chan struct{} // MaxOpenFiles semaphore
	timeouts atomic.Int32  // consecutive call timeouts
}

// FS is a read-only view of a directory on an SFTP server. It implements
// [io/fs.FS], [io/fs.ReadFileFS], [io/fs.ReadDirFS], [io/fs.StatFS] and
// [io/fs.SubFS], and the [github.com/BeatGlow/fs] interfaces on top of them.
// All methods are safe for concurrent use. Create one with [Dial].
//
// Symbolic links are followed on the client, one LSTAT per path component,
// and a link that leads out of the root of the view is an error that matches
// [io/fs.ErrInvalid]. The LSTATs for a path go out together, so resolving it
// costs about one round trip whatever its depth, plus one per link on it.
type FS struct {
	c    *core
	root string // absolute path on the server, symbolic links resolved
	sub  bool   // a Sub view: Close does nothing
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

// failState returns the state that a failed dial or redial with err leaves
// the FS in. An error that fits no class, and one that only shows the server
// answered (a missing root, say), still means the FS is not usable, so both
// give [fs.StateUnreachable].
func failState(err error) fs.State {
	if s, ok := statex.StateOf(err); ok && s != fs.StateConnected {
		return s
	}
	return fs.StateUnreachable
}

// onConn returns the session hook that turns redial events into state
// changes on r.
func onConn(r *statex.Reporter) func(session.ConnEvent, error) {
	if r == nil {
		return nil
	}
	return func(ev session.ConnEvent, err error) {
		switch ev {
		case session.ConnReconnecting:
			r.Set(fs.StateReconnecting, err)
		case session.ConnReconnected:
			r.Set(fs.StateConnected, nil)
		case session.ConnGaveUp:
			r.Set(failState(err), err)
		}
	}
}

// dialOptions is [Dial] with the options collected and the address known.
// It reports the state to opts.state: connecting, then connected, or the
// state the failure implies followed by closed.
func dialOptions(ctx context.Context, opts Options, addr, dialAddr, rootPath string) (*FS, error) {
	r := opts.state
	r.Set(fs.StateConnecting, nil)
	f, err := dialFS(ctx, opts, addr, dialAddr, rootPath)
	if err != nil {
		r.Set(failState(err), err)
		r.Close()
		return nil, err
	}
	r.Set(fs.StateConnected, nil)
	return f, nil
}

func dialFS(ctx context.Context, opts Options, addr, dialAddr, rootPath string) (*FS, error) {
	o, err := opts.resolved()
	if err != nil {
		return nil, err
	}
	if o.User == "" {
		// The provider names the user; ask once.
		cr, err := o.creds.Credentials(ctx, fs.CredentialRequest{URL: fs.RequestURL(&url.URL{Scheme: "sftp", Host: addr}), Attempt: 1})
		if err != nil || cr.Username == "" {
			return nil, fmt.Errorf("%w: no user name from the credentials provider", ErrAuth)
		}
		o.User = cr.Username
	}
	scfg := o.sessionConfig(addr, addr)
	scfg.DialAddr = dialAddr
	scfg.OnConn = onConn(o.state)
	sess, err := session.Dial(ctx, scfg)
	if err != nil {
		return nil, err
	}
	bg, cancel := context.WithCancel(context.Background())
	c := &core{opts: o, log: o.log, sess: sess, ctx: bg, cancel: cancel}
	cn, err := sess.Conn(ctx)
	if err != nil {
		c.shutdown()
		return nil, err
	}
	slots := o.MaxOpenFiles
	if m := cn.Info.MaxOpenHandles; m > 0 {
		slots = min(slots, max(1, m-1)) // keep one handle for listings
	}
	c.slots = make(chan struct{}, slots)

	f := &FS{c: c}
	rctx, rcancel := context.WithTimeout(ctx, o.CallTimeout)
	defer rcancel()
	abs, err := cn.Client.RealPath(rctx, rootPath)
	if err == nil && !validRoot(abs) {
		c.shutdown()
		return nil, fmt.Errorf("sftp: root %q: %w: server returned the path %q, which is not absolute and clean", rootPath, ErrProtocol, abs)
	}
	if err == nil {
		var a wire.Attrs
		if a, err = cn.Client.Stat(rctx, abs); err == nil && a.HasPerm() && !a.IsDir() {
			err = errNotDir
		}
	}
	if err != nil {
		// Convert before shutdown: a closed core reports every error as
		// fs.ErrClosed.
		perr := c.pathError("realpath", rootPath, err).(*gofs.PathError) //nolint:errorlint,forcetypeassert // pathError always returns a *PathError
		c.shutdown()
		return nil, fmt.Errorf("sftp: root %q: %w", rootPath, perr.Err)
	}
	f.root = abs
	// Set only now: a failed dial shuts the core down without closing the
	// reporter, which dialOptions still needs for the failure state.
	c.state = o.state
	c.log.Debug(ctx, "sftp ready", slog.String(logx.KeyPath, abs))
	return f, nil
}

func (c *core) shutdown() {
	c.once.Do(func() {
		c.closed.Store(true)
		c.cancel()
		_ = c.sess.Close()
		c.state.Close()
	})
}

// Ping sends one SFTP STAT of the root of the view and waits for the answer.
// A STAT shows that the SSH connection and the SFTP subsystem both answer,
// which a keepalive request on the SSH connection alone would not. It goes
// through the same path as any other call, so a lost connection is dialed
// again first (see [Options.RetryTimeout]) and the result updates the state
// reported to [github.com/BeatGlow/fs.WithStateFunc]. The whole call,
// reconnecting included, takes no longer than [Options.CallTimeout] (the
// timeout parameter, default 30s) or ctx, whichever ends first. A nil ctx
// means no cancellation beyond the timeout. On a closed FS the error matches
// [io/fs.ErrClosed].
func (f *FS) Ping(ctx context.Context) error {
	c := f.c
	ctx, done, err := c.begin(ctx, "ping", ".")
	if err != nil {
		return err
	}
	defer done()
	callCtx, cancel := context.WithTimeout(ctx, c.opts.CallTimeout)
	defer cancel()
	err = c.call(callCtx, func(ctx context.Context, cn *session.Conn) error {
		_, err := cn.Client.Stat(ctx, f.root)
		return err
	})
	if err != nil {
		err = c.pathError("ping", ".", err)
	}
	// The caller's ctx, not callCtx: running out of CallTimeout says the
	// server did not answer, and Observe must see that.
	c.state.Observe(ctx, err)
	return err
}

// Type returns "sftp".
func (f *FS) Type() string { return "sftp" }

// Close closes the connection. It is safe to call more than once; later
// calls on the FS, its views and its open files fail with
// [io/fs.ErrClosed]. Closing a view made by [FS.Sub] does nothing.
func (f *FS) Close() error {
	if !f.sub {
		f.c.shutdown()
	}
	return nil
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

func (c *core) release() { <-c.slots }

// call runs fn on the live connection with CallTimeout. When the connection
// dies under fn, call dials again and runs fn once more, up to maxRetries
// times and RetryTimeout in all. fn must therefore be safe to repeat.
func (c *core) call(ctx context.Context, fn func(ctx context.Context, cn *session.Conn) error) error {
	start := time.Now()
	for attempt := 1; ; attempt++ {
		cn, err := c.sess.Conn(ctx)
		if err != nil {
			return err
		}
		cctx, cancel := context.WithTimeout(ctx, c.opts.CallTimeout)
		err = fn(cctx, cn)
		timedOut := err != nil && cctx.Err() != nil && ctx.Err() == nil
		cancel()
		switch {
		case err == nil:
			c.timeouts.Store(0)
			return nil
		case timedOut:
			if c.timeouts.Add(1) >= maxTimeouts {
				c.timeouts.Store(0)
				c.sess.Invalidate(cn)
			}
			return fmt.Errorf("sftp: no reply within %v: %w", c.opts.CallTimeout, context.DeadlineExceeded)
		case ctx.Err() == nil && cn.Dead() && c.opts.RetryTimeout > 0 && attempt <= maxRetries &&
			time.Since(start) < c.opts.RetryTimeout && !errors.Is(err, client.ErrProtocol):
			c.log.Debug(ctx, "sftp retry after lost connection", slog.Int(logx.KeyAttempt, attempt), slog.Any(logx.KeyErr, err))
			continue
		}
		return err
	}
}

// join returns the server path of the elements below the root of the view.
func (f *FS) join(elems []string) string {
	if len(elems) == 0 {
		return f.root
	}
	if f.root == "/" {
		return "/" + strings.Join(elems, "/")
	}
	return f.root + "/" + strings.Join(elems, "/")
}

func baseName(name string) string {
	if name == "." {
		return "."
	}
	return path.Base(name)
}

func check(op, name string) error {
	if !gofs.ValidPath(name) {
		return &gofs.PathError{Op: op, Path: name, Err: gofs.ErrInvalid}
	}
	return nil
}

// Stat returns the file info of name, following symbolic links.
func (f *FS) Stat(name string) (gofs.FileInfo, error) {
	return f.StatContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatContext is like [FS.Stat] and honours ctx.
func (f *FS) StatContext(ctx context.Context, name string) (fs.FileInfo, error) {
	fi, err := f.stat(ctx, name)
	if err != nil {
		return nil, err // not fi: a nil *fileInfo in an interface is not nil
	}
	return fi, nil
}

func (f *FS) stat(ctx context.Context, name string) (*fileInfo, error) {
	if err := check("stat", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	defer done()
	var r resolution
	err = f.c.call(ctx, func(ctx context.Context, cn *session.Conn) (err error) {
		r, err = f.resolve(ctx, cn.Client, name)
		return err
	})
	if err != nil {
		return nil, f.c.pathError("stat", name, err)
	}
	return newInfo(baseName(name), r.attrs), nil
}

// StatTyped is like [FS.Stat] but also reports the file system type, "sftp".
func (f *FS) StatTyped(name string) (fs.TypedFileInfo, error) {
	return f.StatTypedContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatTypedContext is like [FS.StatTyped] and honours ctx.
func (f *FS) StatTypedContext(ctx context.Context, name string) (fs.TypedFileInfo, error) {
	fi, err := f.stat(ctx, name)
	if err != nil {
		return nil, err
	}
	return fi, nil
}

// ReadDir lists the directory name, sorted by file name.
func (f *FS) ReadDir(name string) ([]gofs.DirEntry, error) {
	return f.ReadDirContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadDirContext is like [FS.ReadDir] and honours ctx. The entries come from
// READDIR replies, which carry the attributes of each entry, so a listing
// needs no request per entry; a server that leaves the attributes out gets
// one LSTAT per entry. An entry that is a symbolic link reports the link's
// own type; use [FS.Stat] to see its target. Names that are not valid UTF-8 are
// left out.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if err := check("readdir", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "readdir", name)
	if err != nil {
		return nil, err
	}
	defer done()
	var out []fs.DirEntry
	err = f.c.call(ctx, func(ctx context.Context, cn *session.Conn) error {
		r, err := f.resolve(ctx, cn.Client, name)
		if err != nil {
			return err
		}
		if r.attrs.HasPerm() && !r.attrs.IsDir() {
			return errNotDir
		}
		out, err = f.c.list(ctx, cn.Client, r.real)
		return err
	})
	if err != nil {
		return nil, f.c.pathError("readdir", name, err)
	}
	return out, nil
}

// list reads the directory at the server path dir.
func (c *core) list(ctx context.Context, cl *client.Client, dir string) ([]fs.DirEntry, error) {
	ents, err := cl.ReadDir(ctx, dir)
	if err != nil {
		return nil, err
	}
	out := make([]fs.DirEntry, 0, len(ents))
	var missing []int // indexes into out
	for _, e := range ents {
		if !utf8.ValidString(e.Name) {
			c.log.Debug(ctx, "sftp entry with invalid UTF-8 name skipped", slog.String(logx.KeyPath, dir))
			continue
		}
		if e.Attrs.Flags == 0 {
			missing = append(missing, len(out))
		}
		out = append(out, dirEntry{info: newInfo(e.Name, e.Attrs)})
	}
	if len(missing) > 0 {
		if err := c.fillAttrs(ctx, cl, dir, out, missing); err != nil {
			return nil, err
		}
		out = slices.DeleteFunc(out, func(e fs.DirEntry) bool { return e == nil })
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// fillAttrs sends an LSTAT for each entry in idx and stores the result. An
// entry that no longer exists becomes nil.
func (c *core) fillAttrs(ctx context.Context, cl *client.Client, dir string, out []fs.DirEntry, idx []int) error {
	var (
		wg           sync.WaitGroup
		mu           sync.Mutex
		first        error
		sem          = make(chan struct{}, min(lstatFanout, max(c.opts.MaxInFlight, 1)))
		ictx, cancel = context.WithCancel(ctx)
	)
	defer cancel()
	for _, i := range idx {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			name := out[i].Name()
			p := strings.TrimSuffix(dir, "/") + "/" + name
			a, err := cl.LStat(ictx, p)
			mu.Lock()
			defer mu.Unlock()
			var se *client.StatusError
			if errors.As(err, &se) && se.Code == wire.StatusNoSuchFile {
				out[i] = nil // removed since the listing
				return
			}
			if err != nil {
				if first == nil {
					first = err
					cancel()
				}
				return
			}
			out[i] = dirEntry{info: newInfo(name, a)}
		}()
	}
	wg.Wait()
	return first
}

// ReadFile returns the contents of the file name. A file larger than
// [Options.MaxReadFile] fails with an error that matches [io/fs.ErrInvalid].
func (f *FS) ReadFile(name string) ([]byte, error) {
	return f.ReadFileContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadFileContext is like [FS.ReadFile] and honours ctx. It reads in pieces of
// 4 MiB, each with its own CallTimeout.
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	file, err := f.open(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	if file.dir {
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errIsDir}
	}
	limit := f.c.opts.MaxReadFile
	if file.info.size > limit {
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errTooBig}
	}
	ctx, done, err := f.c.begin(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	defer done()
	// The size is the server's claim: allocate at most readFilePrealloc up
	// front and let the buffer grow with the data that arrives. size+1
	// would overflow for a size of MaxInt64.
	buf := make([]byte, 0, min(file.info.size, limit, readFilePrealloc-1)+1)
	for {
		if len(buf) == cap(buf) {
			buf = slices.Grow(buf, 512)
		}
		// Read at most one byte past the limit, so a server that
		// under-reports the size cannot make us return more than limit.
		want := min(cap(buf)-len(buf), readFileChunk)
		if remaining := limit - int64(len(buf)); remaining < int64(want) {
			want = int(remaining) + 1
		}
		p := buf[len(buf) : len(buf)+want]
		n, err := file.readAt(ctx, p, int64(len(buf)))
		buf = buf[:len(buf)+n]
		if int64(len(buf)) > limit {
			return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errTooBig}
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, file.fail("readfile", err)
		}
	}
}

// Sub returns a view of the directory dir. It shares the connection with f,
// and symbolic links in it may not lead out of dir. Closing the view does
// nothing.
func (f *FS) Sub(dir string) (gofs.FS, error) {
	if err := check("sub", dir); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(nil, "sub", dir) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	defer done()
	var r resolution
	err = f.c.call(ctx, func(ctx context.Context, cn *session.Conn) (err error) {
		r, err = f.resolve(ctx, cn.Client, dir)
		return err
	})
	if err != nil {
		return nil, f.c.pathError("sub", dir, err)
	}
	if r.attrs.HasPerm() && !r.attrs.IsDir() {
		return nil, &gofs.PathError{Op: "sub", Path: dir, Err: errNotDir}
	}
	return &FS{c: f.c, root: r.real, sub: true}, nil
}

// Open opens the named file or directory.
func (f *FS) Open(name string) (gofs.File, error) {
	file, err := f.OpenContext(nil, name) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	return file, nil
}

// OpenContext is like [FS.Open] and honours ctx. A regular file holds an open
// slot (see [Options.MaxOpenFiles]) and a server handle until it is closed.
func (f *FS) OpenContext(ctx context.Context, name string) (fs.File, error) {
	file, err := f.open(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

// validRoot reports whether p, the server's answer to REALPATH for the root,
// is absolute and already clean. Anything else is not a canonical path, and
// the walk below it would not stay where the server says.
func validRoot(p string) bool {
	return path.IsAbs(p) && path.Clean(p) == p
}
