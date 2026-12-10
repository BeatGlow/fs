package smb

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

const (
	// DefaultPort is the SMB port (Direct TCP, MS-SMB2 section 2.1).
	DefaultPort = "445"

	// readFilePrealloc caps the buffer ReadFile allocates up front, since
	// the size it is based on comes from the server.
	readFilePrealloc = 16 << 20

	// workstation is the NTLM workstation name when the host name does
	// not fit.
	workstation = "BEATGLOW"

	// closeTimeout bounds cleanup requests (CLOSE, TREE_DISCONNECT,
	// LOGOFF) sent without a caller context.
	closeTimeout = 5 * time.Second
)

// core is the state shared by an FS, its Sub views and its files.
type core struct {
	conn        *session.Conn
	l           *login
	cfg         client.Config
	log         logx.Logger
	maxReadFile int64
	readAhead   int64
	slots       chan struct{} // one token per open File (MaxOpenFiles)
	done        chan struct{} // closed by Close
	closed      atomic.Bool
	once        sync.Once
	errC        error

	// Share mode (a share in the URL): the one tree and its client.
	tree *session.Tree
	cl   *client.Client

	// Host mode (no share in the URL): shares are connected on first
	// use, and ipc lists them.
	host   bool
	hidden bool

	upMu     sync.Mutex // serialises session upgrades
	mu       sync.Mutex // guards the fields below
	sess     *session.Session
	weak     bool                  // sess is anonymous, guest or unsigned
	sessions []*session.Session    // every session, logged off by Close
	ipc      *session.Tree         // host mode
	shares   map[string]*shareConn // host mode, by lower-case name
	known    map[string]Share      // host mode: the last share list
}

// FS is a read-only file system on one SMB share. It implements
// [fs.FS], [fs.TypedStatFS], [io/fs.SubFS] and [io/fs.ReadFileFS]. It is
// safe for concurrent use. Call [FS.Close] to disconnect.
type FS struct {
	c    *core
	root string // slash-separated path inside the share, "." for the share root
}

var (
	_ fs.FS          = (*FS)(nil)
	_ fs.TypedStatFS = (*FS)(nil)
	_ gofs.SubFS     = (*FS)(nil)
)

// dial connects to addr, logs in and connects to share. An empty share
// opens the server in host mode: the root lists the shares.
func dial(ctx context.Context, o *Options, l *login, addr, share, root string) (_ *FS, err error) {
	ctx, cancel := context.WithTimeout(ctx, o.DialTimeout)
	defer cancel()
	dialer := o.Dialer
	if dialer == nil {
		var d net.Dialer
		dialer = d.DialContext
	}
	nc, err := dialer(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("smb: %w", err)
	}
	dialects, err := o.dialects()
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	conn := session.NewConn(nc, session.Config{
		ServerName:     l.host,
		Logger:         o.log,
		Dialects:       dialects,
		RequireSigning: o.RequireSigning,
		Encryption:     o.Encryption,
		CallTimeout:    o.CallTimeout,
		MaxInFlight:    o.MaxInFlight,
	})
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()
	// The context bounds the whole login, also inside a single read.
	stop := context.AfterFunc(ctx, func() { _ = nc.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Negotiate(ctx); err != nil {
		return nil, err
	}
	c := &core{
		conn: conn, l: l, log: o.log,
		cfg: client.Config{
			DirBuffer: uint32(o.DirBuffer), //nolint:gosec // at most 1 MiB
			ReadSize:  uint32(o.ReadSize),  //nolint:gosec // at most 8 MiB
			Pipeline:  o.MaxInFlight,
			Log:       o.log,
		},
		maxReadFile: o.MaxReadFile, readAhead: o.ReadAhead,
		slots: make(chan struct{}, o.MaxOpenFiles), done: make(chan struct{}),
		host: share == "", hidden: o.HiddenShares,
	}
	connectTo := share
	if c.host {
		connectTo = ipcShare
	}
	sess, tree, err := l.connect(ctx, conn, connectTo)
	if err != nil {
		return nil, convertLogin(err)
	}
	c.sess, c.sessions = sess, []*session.Session{sess}
	c.weak = sess.IsGuest() || sess.IsAnonymous() || !sess.Signed()
	if c.host {
		c.ipc, c.shares = tree, make(map[string]*shareConn)
	} else {
		c.tree = tree
		if c.cl, err = client.New(ctx, tree, c.cfg); err != nil {
			return nil, err
		}
	}
	f := &FS{c: c, root: root}
	fi, err := f.stat(ctx, ".")
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, &gofs.PathError{Op: "open", Path: root, Err: errNotDir}
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return f, nil
}

// convertLogin returns login errors with the internal status errors
// converted; errors that already match ErrAuth or name the share pass
// unchanged.
func convertLogin(err error) error {
	var se *session.StatusError
	if errors.Is(err, ErrAuth) || !errors.As(err, &se) {
		return err
	}
	return fmt.Errorf("smb: %w", convert(err))
}

// Type returns "smb".
func (f *FS) Type() string { return kind }

// Close disconnects from the share and the server. Files opened from the
// FS stop working. It is safe to call more than once; Sub views share the
// connection, and closing any of them closes it.
func (f *FS) Close() error {
	c := f.c
	c.once.Do(func() {
		c.closed.Store(true)
		close(c.done)
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		c.mu.Lock()
		trees := []*session.Tree{c.tree, c.ipc}
		for _, sc := range c.shares {
			select {
			case <-sc.ready:
				trees = append(trees, sc.tree)
			default: // still connecting; the logoff ends it
			}
		}
		sessions := c.sessions
		c.mu.Unlock()
		for _, t := range trees {
			if t != nil {
				_ = t.Disconnect(ctx)
			}
		}
		for _, s := range sessions {
			_ = s.Logoff(ctx)
		}
		c.errC = c.conn.Close()
		if errors.Is(c.errC, session.ErrClosed) {
			c.errC = nil
		}
	})
	return c.errC
}

// begin checks ctx and the FS state before an operation and returns the
// context for its requests. Each response is bounded by CallTimeout in
// the session, so a server that keeps answering STATUS_PENDING is not cut
// off. The caller must call the cancel function.
func (c *core) begin(ctx context.Context, op, name string) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ctx, func() {}, &gofs.PathError{Op: op, Path: name, Err: err}
	}
	if c.closed.Load() {
		return ctx, func() {}, &gofs.PathError{Op: op, Path: name, Err: gofs.ErrClosed}
	}
	return ctx, func() {}, nil
}

// check validates name: an io/fs path without characters SMB cannot
// carry in a name (backslash, colon, NUL).
func check(op, name string) error {
	if !gofs.ValidPath(name) || !utf8.ValidString(name) || strings.ContainsAny(name, "\\:\x00") {
		return &gofs.PathError{Op: op, Path: name, Err: gofs.ErrInvalid}
	}
	return nil
}

// full returns the share-relative path of name.
func (f *FS) full(name string) string {
	if f.root == "." {
		return name
	}
	if name == "." {
		return f.root
	}
	return f.root + "/" + name
}

func baseName(name string) string {
	if name == "." {
		return "."
	}
	return path.Base(name)
}

// Stat returns file info for name, following symbolic links.
func (f *FS) Stat(name string) (gofs.FileInfo, error) { return f.StatContext(nil, name) } //nolint:staticcheck // nil means no cancellation

// StatContext is Stat with a context. It costs one round trip.
func (f *FS) StatContext(ctx context.Context, name string) (fs.FileInfo, error) {
	fi, err := f.stat(ctx, name)
	if err != nil {
		return nil, err
	}
	return fi, nil
}

func (f *FS) stat(ctx context.Context, name string) (fs.TypedFileInfo, error) {
	ctx, cancel, err := f.c.begin(ctx, "stat", name)
	defer cancel()
	if err != nil {
		return nil, err
	}
	if err := check("stat", name); err != nil {
		return nil, err
	}
	full := f.full(name)
	if f.c.host && full == "." {
		return rootInfo(baseName(name)), nil
	}
	cl, p, share, err := f.c.target(ctx, full)
	if err != nil {
		return nil, f.c.pathError("stat", name, err)
	}
	if share != "" && p == "." {
		// Connecting proved the share exists and admits this session.
		return f.c.shareRootInfo(baseName(name), share), nil
	}
	info, err := cl.Stat(ctx, p)
	if err != nil {
		return nil, f.c.pathError("stat", name, err)
	}
	return infoOf(baseName(name), info, cl.VolumeSerial()), nil
}

// StatTyped is Stat returning a [fs.TypedFileInfo].
func (f *FS) StatTyped(name string) (fs.TypedFileInfo, error) {
	return f.StatTypedContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatTypedContext is StatTyped with a context.
func (f *FS) StatTypedContext(ctx context.Context, name string) (fs.TypedFileInfo, error) {
	fi, err := f.stat(ctx, name)
	if err != nil {
		return nil, err
	}
	return fi, nil
}

// ReadDir reads the named directory, sorted by name.
func (f *FS) ReadDir(name string) ([]gofs.DirEntry, error) {
	return f.ReadDirContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadDirContext is ReadDir with a context. A directory whose listing
// fits in one buffer costs one round trip; the CLOSE is not waited for.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]fs.DirEntry, error) {
	ctx, cancel, err := f.c.begin(ctx, "readdir", name)
	defer cancel()
	if err != nil {
		return nil, err
	}
	if err := check("readdir", name); err != nil {
		return nil, err
	}
	full := f.full(name)
	if f.c.host && full == "." {
		ents, err := f.c.listShares(ctx)
		if err != nil {
			return nil, f.c.pathError("readdir", name, err)
		}
		return ents, nil
	}
	cl, p, _, err := f.c.target(ctx, full)
	if err != nil {
		return nil, f.c.pathError("readdir", name, err)
	}
	ents, err := cl.List(ctx, p)
	if err != nil {
		return nil, f.c.pathError("readdir", name, err)
	}
	return entries(cl, ents), nil
}

// entries converts a listing from cl, sorted by name.
func entries(cl *client.Client, ents []wire.DirEntry) []fs.DirEntry {
	out := make([]fs.DirEntry, 0, len(ents))
	serial := cl.VolumeSerial()
	for i := range ents {
		e := &ents[i]
		out = append(out, dirEntry{newInfo(e.Name, &e.FileTimes, e.FileID, e.ReparseTag, serial)})
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out
}

// ReadFile reads the named file.
func (f *FS) ReadFile(name string) ([]byte, error) {
	return f.ReadFileContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadFileContext is ReadFile with a context. Files larger than
// Options.MaxReadFile fail with an error that matches [io/fs.ErrInvalid].
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	file, err := f.open(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	if file.info.IsDir() {
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errIsDir}
	}
	size := file.info.Size()
	maxReadFile := f.c.maxReadFile
	if size > maxReadFile {
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errTooBig}
	}
	buf := make([]byte, 0, min(size, readFilePrealloc)+1)
	for {
		if len(buf) == cap(buf) {
			buf = slices.Grow(buf, int(min(int64(max(cap(buf), 4096)), maxReadFile-int64(len(buf))+1)))
		}
		n, err := file.ReadContext(ctx, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if int64(len(buf)) > maxReadFile {
			return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errTooBig}
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// Sub returns a view of the subtree at dir, sharing the connection.
func (f *FS) Sub(dir string) (gofs.FS, error) {
	if err := check("sub", dir); err != nil {
		return nil, err
	}
	if dir == "." {
		return f, nil
	}
	fi, err := f.stat(context.Background(), dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, &gofs.PathError{Op: "sub", Path: dir, Err: errNotDir}
	}
	return &FS{c: f.c, root: f.full(dir)}, nil
}

// Open opens the named file or directory for reading.
func (f *FS) Open(name string) (gofs.File, error) {
	file, err := f.open(nil, "open", name) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	return file, nil
}

// OpenContext is Open with a context. It costs one round trip.
func (f *FS) OpenContext(ctx context.Context, name string) (fs.File, error) {
	file, err := f.open(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

func (f *FS) open(ctx context.Context, op, name string) (*File, error) {
	ctx, cancel, err := f.c.begin(ctx, op, name)
	defer cancel()
	if err != nil {
		return nil, err
	}
	if err := check(op, name); err != nil {
		return nil, err
	}
	full := f.full(name)
	if f.c.host && full == "." {
		// The host root lists shares; it holds no handle and no slot.
		return &File{c: f.c, name: name, info: rootInfo(baseName(name)), root: true}, nil
	}
	cl, p, share, err := f.c.target(ctx, full)
	if err != nil {
		return nil, f.c.pathError(op, name, err)
	}
	select {
	case f.c.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, &gofs.PathError{Op: op, Path: name, Err: ctx.Err()}
	case <-f.c.done:
		return nil, &gofs.PathError{Op: op, Path: name, Err: gofs.ErrClosed}
	}
	h, err := cl.Open(ctx, p)
	if err != nil {
		<-f.c.slots
		return nil, f.c.pathError(op, name, err)
	}
	var info fs.TypedFileInfo = infoOf(baseName(name), &h.Info, cl.VolumeSerial())
	if share != "" && p == "." {
		info = f.c.shareRootInfo(baseName(name), share)
	}
	return &File{c: f.c, cl: cl, name: name, h: h, info: info}, nil
}
