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

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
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
	l            *login
	cfg          client.Config
	pin          bool   // pin the first dial's IP address (default dialer)
	pinned       string // the address redials go to, set by the first dial
	serverGUID   [16]byte
	dialect      wire.Dialect // with serverGUID, the first link's server
	sessCfg      session.Config
	log          logx.Logger
	state        *statex.Reporter // nil without fs.WithStateFunc
	addr         string
	urlShare     string // the URL's share; "" in host mode
	dialer       func(ctx context.Context, network, addr string) (net.Conn, error)
	signed       atomic.Bool // some link of this FS had a signed user session
	smb2Warn     sync.Once   // guards the warning that the server offers only SMB 2.x
	dialTimeout  time.Duration
	retryTimeout time.Duration // <= 0: no reconnects
	keepAliveIv  time.Duration // <= 0: no keepalive
	maxReadFile  int64
	readAhead    int64
	slots        chan struct{}   // one token per open File (MaxOpenFiles)
	dialSem      chan struct{}   // serialises redials, ctx-aware
	done         chan struct{}   // closed by Close
	closeCtx     context.Context // cancelled by Close, to stop dials
	closeCancel  context.CancelFunc
	closed       atomic.Bool
	wg           sync.WaitGroup
	once         sync.Once
	errC         error

	// Host mode (no share in the URL): shares are connected on first
	// use, and IPC$ lists them.
	host   bool
	hidden bool

	upSem   chan struct{} // serialises session upgrades, ctx-aware
	mu      sync.Mutex    // guards the fields below and those of cur marked so
	cur     *link
	gen     uint64
	tick    uint64           // host mode: share use clock, for evictShare
	upErr   error            // host mode: the last upgrade refused for good
	upErrAt time.Time        // and when
	known   map[string]Share // host mode: the last share list
}

// FS is a read-only file system on one SMB share. It implements
// [github.com/BeatGlow/fs.FS], [github.com/BeatGlow/fs.TypedStatFS],
// [io/fs.SubFS] and [io/fs.ReadFileFS]. It is safe for concurrent use. Call
// [FS.Close] to disconnect.
type FS struct {
	c    *core
	root string // slash-separated path inside the share, "." for the share root
}

var (
	_ fs.FS          = (*FS)(nil)
	_ fs.TypedStatFS = (*FS)(nil)
	_ gofs.SubFS     = (*FS)(nil)
	_ fs.Pinger      = (*FS)(nil)
)

// dial connects to addr, logs in and connects to share. An empty share
// opens the server in host mode: the root lists the shares. It does not
// retry: a wrong address, password or share fails at once.
func dial(ctx context.Context, o *Options, l *login, addr, share, root string) (*FS, error) {
	// Connecting comes first, so a failure before the first dial still
	// ends with a closed state.
	o.state.Set(fs.StateConnecting, nil)
	dialects, err := o.dialects()
	if err != nil {
		o.state.Set(failState(err), err)
		o.state.Close()
		return nil, err
	}
	dialer := o.Dialer
	if dialer == nil {
		var d net.Dialer
		dialer = d.DialContext
	}
	c := &core{
		l: l, log: o.log, state: o.state, addr: addr, urlShare: share, dialer: dialer, pin: o.Dialer == nil,
		sessCfg: session.Config{
			ServerName:     l.host,
			Logger:         o.log,
			Dialects:       dialects,
			RequireSigning: o.RequireSigning,
			Encryption:     o.Encryption,
			CallTimeout:    o.CallTimeout,
			MaxInFlight:    o.MaxInFlight,
		},
		cfg: client.Config{
			DirBuffer:  uint32(o.DirBuffer), //nolint:gosec // at most 1 MiB
			ReadSize:   uint32(o.ReadSize),  //nolint:gosec // at most 8 MiB
			Pipeline:   o.MaxInFlight,
			MaxEntries: o.MaxEntries,
			Log:        o.log,
		},
		dialTimeout: o.DialTimeout, retryTimeout: o.RetryTimeout, keepAliveIv: o.KeepAlive,
		maxReadFile: o.MaxReadFile, readAhead: o.ReadAhead,
		slots: make(chan struct{}, o.MaxOpenFiles), dialSem: make(chan struct{}, 1), upSem: make(chan struct{}, 1), done: make(chan struct{}),
		host: share == "", hidden: o.HiddenShares,
	}
	c.closeCtx, c.closeCancel = context.WithCancel(context.Background())
	ctx, cancel := context.WithTimeout(ctx, o.DialTimeout)
	defer cancel()
	k, err := c.dialLink(ctx, true)
	if err != nil {
		c.closeCancel()
		c.state.Set(failState(err), err)
		c.state.Close()
		return nil, err
	}
	if err := c.install(k); err != nil {
		c.closeCancel()
		c.state.Set(failState(err), err)
		c.state.Close()
		return nil, err
	}
	f := &FS{c: c, root: root}
	fi, err := f.stat(ctx, ".")
	if err == nil && !fi.IsDir() {
		err = &gofs.PathError{Op: "open", Path: root, Err: errNotDir}
	}
	if err != nil {
		c.state.Set(failState(err), err)
		_ = f.Close()
		return nil, err
	}
	c.state.Set(fs.StateConnected, nil)
	return f, nil
}

// convertLogin returns login errors with the internal status errors
// converted; errors that already match [ErrAuth] or name the share pass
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
// FS stop working. It is safe to call more than once; [FS.Sub] views share the
// connection, and closing any of them closes it.
func (f *FS) Close() error {
	c := f.c
	c.once.Do(func() {
		c.mu.Lock()
		c.closed.Store(true)
		close(c.done)
		c.closeCancel()
		k := c.cur
		var (
			trees    []*session.Tree
			sessions []*session.Session
		)
		if k != nil {
			trees = []*session.Tree{k.tree, k.ipc}
			for _, sc := range k.shares {
				select {
				case <-sc.ready:
					trees = append(trees, sc.tree)
				default: // still connecting; the logoff ends it
				}
			}
			sessions = k.sessions
		}
		c.mu.Unlock()
		if k != nil {
			if !k.dead() {
				ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
				for _, t := range trees {
					if t != nil {
						_ = t.Disconnect(ctx)
					}
				}
				for _, s := range sessions {
					_ = s.Logoff(ctx)
				}
				cancel()
			}
			c.errC = k.conn.Close()
			if errors.Is(c.errC, session.ErrClosed) {
				c.errC = nil
			}
		}
		c.wg.Wait()
		c.state.Close()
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

// check validates name: an [io/fs] path without characters SMB cannot
// carry in a name (backslash, colon, NUL). Symbolic link targets pass the
// same check (see [client.ValidPath]).
func check(op, name string) error {
	if !client.ValidPath(name) {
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

// StatContext is [FS.Stat] with a context. It costs one round trip.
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
	var out fs.TypedFileInfo
	err = f.c.call(ctx, func(ctx context.Context, k *link) error {
		pl, err := f.c.target(ctx, k, f.root, full)
		if err != nil {
			return err
		}
		defer pl.release()
		if pl.share != "" && pl.path == "." {
			// Connecting proved the share exists and admits this session.
			out = f.c.shareRootInfo(baseName(name), pl.share)
			return nil
		}
		info, err := pl.cl.Stat(ctx, pl.root, pl.path)
		if err != nil {
			return err
		}
		out = infoOf(baseName(name), info, pl.cl.VolumeSerial())
		return nil
	})
	if err != nil {
		return nil, f.c.pathError("stat", name, err)
	}
	return out, nil
}

// StatTyped is [FS.Stat] returning a [github.com/BeatGlow/fs.TypedFileInfo].
func (f *FS) StatTyped(name string) (fs.TypedFileInfo, error) {
	return f.StatTypedContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatTypedContext is [FS.StatTyped] with a context.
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

// ReadDirContext is [FS.ReadDir] with a context. A directory whose listing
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
	var out []fs.DirEntry
	err = f.c.call(ctx, func(ctx context.Context, k *link) error {
		if f.c.host && full == "." {
			ents, err := f.c.listShares(ctx, k)
			out = ents
			return err
		}
		pl, err := f.c.target(ctx, k, f.root, full)
		if err != nil {
			return err
		}
		defer pl.release()
		ents, err := pl.cl.List(ctx, pl.root, pl.path)
		if err != nil {
			return err
		}
		out = entries(pl.cl, ents)
		return nil
	})
	if err != nil {
		return nil, f.c.pathError("readdir", name, err)
	}
	return out, nil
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

// ReadFileContext is [FS.ReadFile] with a context. Files larger than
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

// OpenContext is [FS.Open] with a context. It costs one round trip.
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
	select {
	case f.c.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, &gofs.PathError{Op: op, Path: name, Err: ctx.Err()}
	case <-f.c.done:
		return nil, &gofs.PathError{Op: op, Path: name, Err: gofs.ErrClosed}
	}
	file := &File{c: f.c, name: name, full: full, fsRoot: f.root}
	err = f.c.call(ctx, func(ctx context.Context, k *link) error {
		pl, err := f.c.target(ctx, k, f.root, full)
		if err != nil {
			return err
		}
		h, err := pl.cl.Open(ctx, pl.root, pl.path)
		if err != nil {
			pl.release()
			return err
		}
		file.info = infoOf(baseName(name), &h.Info, pl.cl.VolumeSerial())
		if pl.share != "" && pl.path == "." {
			file.info = f.c.shareRootInfo(baseName(name), pl.share)
		}
		file.cl, file.h, file.gen, file.orig, file.release = pl.cl, h, k.gen, h.Info, pl.release
		return nil
	})
	if err != nil {
		<-f.c.slots
		return nil, f.c.pathError(op, name, err)
	}
	return file, nil
}
