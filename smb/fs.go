package smb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

const (
	// DefaultPort is the SMB port (Direct TCP, MS-SMB2 section 2.1).
	DefaultPort = "445"

	// dialTimeout bounds connecting and logging in.
	dialTimeout = 15 * time.Second

	// maxReadFile is the largest file ReadFile reads.
	maxReadFile = 256 << 20

	// readFilePrealloc caps the buffer ReadFile allocates up front, since
	// the size it is based on comes from the server.
	readFilePrealloc = 16 << 20

	// workstation is the name sent in NTLM messages.
	workstation = "BEATGLOW"
)

// core is the state shared by an FS, its Sub views and its files.
type core struct {
	conn   *session.Conn
	sess   *session.Session
	tree   *session.Tree
	cl     *client.Client
	log    logx.Logger
	closed atomic.Bool
	once   sync.Once
	errC   error
}

// FS is a read-only file system on one SMB share. It implements
// [pfs.FS], [pfs.TypedStatFS], [io/fs.SubFS] and [io/fs.ReadFileFS]. It is
// safe for concurrent use. Call [FS.Close] to disconnect.
type FS struct {
	c    *core
	root string // slash-separated path inside the share, "." for the share root
}

var (
	_ pfs.FS          = (*FS)(nil)
	_ pfs.TypedStatFS = (*FS)(nil)
	_ fs.SubFS        = (*FS)(nil)
)

// dial connects to addr, logs in anonymously and connects to share.
func dial(ctx context.Context, log logx.Logger, addr, host, share, root string) (_ *FS, err error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	var d net.Dialer
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("smb: %w", err)
	}
	conn := session.NewConn(nc, session.Config{ServerName: host, Logger: log})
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
	sess, err := conn.SessionSetup(ctx, ntlm.NewAnonymous(workstation))
	if err != nil {
		return nil, authError(err)
	}
	log.Warn(ctx, "smb session is anonymous and unsigned")
	tree, err := sess.TreeConnect(ctx, host, share)
	if err != nil {
		return nil, fmt.Errorf("smb: share %q: %w", share, authError(err))
	}
	cl, err := client.New(ctx, tree, log)
	if err != nil {
		return nil, err
	}
	f := &FS{c: &core{conn: conn, sess: sess, tree: tree, cl: cl, log: log}, root: root}
	fi, err := f.stat(ctx, ".")
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: root, Err: errNotDir}
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return f, nil
}

// authError marks logon and access failures at SESSION_SETUP or
// TREE_CONNECT as [ErrAuth].
func authError(err error) error {
	var se *session.StatusError
	if errors.As(err, &se) && (isAuthStatus(se.Status) || se.Status == wire.StatusAccessDenied) {
		return fmt.Errorf("%w: %w", ErrAuth, convert(err))
	}
	return convert(err)
}

// Type returns "smb".
func (f *FS) Type() string { return "smb" }

// Close disconnects from the share and the server. Files opened from the
// FS stop working. It is safe to call more than once; Sub views share the
// connection, and closing any of them closes it.
func (f *FS) Close() error {
	c := f.c
	c.once.Do(func() {
		c.closed.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.tree.Disconnect(ctx)
		_ = c.sess.Logoff(ctx)
		c.errC = c.conn.Close()
		if errors.Is(c.errC, session.ErrClosed) {
			c.errC = nil
		}
	})
	return c.errC
}

// begin checks ctx and the FS state before an operation.
func (c *core) begin(ctx context.Context, op, name string) (context.Context, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ctx, &fs.PathError{Op: op, Path: name, Err: err}
	}
	if c.closed.Load() {
		return ctx, &fs.PathError{Op: op, Path: name, Err: fs.ErrClosed}
	}
	return ctx, nil
}

// check validates name: an io/fs path without characters SMB cannot
// carry in a name (backslash, colon, NUL).
func check(op, name string) error {
	if !fs.ValidPath(name) || !utf8.ValidString(name) || strings.ContainsAny(name, "\\:\x00") {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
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
func (f *FS) Stat(name string) (fs.FileInfo, error) { return f.StatContext(nil, name) } //nolint:staticcheck // nil means no cancellation

// StatContext is Stat with a context. It costs one round trip.
func (f *FS) StatContext(ctx context.Context, name string) (pfs.FileInfo, error) {
	fi, err := f.stat(ctx, name)
	if err != nil {
		return nil, err
	}
	return fi, nil
}

func (f *FS) stat(ctx context.Context, name string) (*fileInfo, error) {
	ctx, err := f.c.begin(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	if err := check("stat", name); err != nil {
		return nil, err
	}
	info, err := f.c.cl.Stat(ctx, f.full(name))
	if err != nil {
		return nil, f.c.pathError("stat", name, err)
	}
	return infoOf(baseName(name), info, f.c.cl.VolumeSerial()), nil
}

// StatTyped is Stat returning a [pfs.TypedFileInfo].
func (f *FS) StatTyped(name string) (pfs.TypedFileInfo, error) {
	return f.StatTypedContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatTypedContext is StatTyped with a context.
func (f *FS) StatTypedContext(ctx context.Context, name string) (pfs.TypedFileInfo, error) {
	fi, err := f.stat(ctx, name)
	if err != nil {
		return nil, err
	}
	return fi, nil
}

// ReadDir reads the named directory, sorted by name.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	return f.ReadDirContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadDirContext is ReadDir with a context. A directory whose listing
// fits in one buffer costs one round trip; the CLOSE is not waited for.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]pfs.DirEntry, error) {
	ctx, err := f.c.begin(ctx, "readdir", name)
	if err != nil {
		return nil, err
	}
	if err := check("readdir", name); err != nil {
		return nil, err
	}
	ents, err := f.c.cl.List(ctx, f.full(name))
	if err != nil {
		return nil, f.c.pathError("readdir", name, err)
	}
	return f.c.entries(ents), nil
}

func (c *core) entries(ents []wire.DirEntry) []pfs.DirEntry {
	out := make([]pfs.DirEntry, 0, len(ents))
	serial := c.cl.VolumeSerial()
	for i := range ents {
		e := &ents[i]
		out = append(out, dirEntry{newInfo(e.Name, &e.FileTimes, e.FileID, e.ReparseTag, serial)})
	}
	slices.SortFunc(out, func(a, b pfs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out
}

// ReadFile reads the named file.
func (f *FS) ReadFile(name string) ([]byte, error) {
	return f.ReadFileContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadFileContext is ReadFile with a context. Files larger than 256 MiB
// fail with an error that matches [io/fs.ErrInvalid].
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	file, err := f.open(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	if file.info.IsDir() {
		return nil, &fs.PathError{Op: "readfile", Path: name, Err: errIsDir}
	}
	size := file.info.Size()
	if size > maxReadFile {
		return nil, &fs.PathError{Op: "readfile", Path: name, Err: errTooBig}
	}
	buf := make([]byte, 0, min(size, readFilePrealloc)+1)
	for {
		if len(buf) == cap(buf) {
			buf = slices.Grow(buf, min(max(cap(buf), 4096), maxReadFile-len(buf)+1))
		}
		n, err := file.ReadContext(ctx, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if len(buf) > maxReadFile {
			return nil, &fs.PathError{Op: "readfile", Path: name, Err: errTooBig}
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
func (f *FS) Sub(dir string) (fs.FS, error) {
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
		return nil, &fs.PathError{Op: "sub", Path: dir, Err: errNotDir}
	}
	return &FS{c: f.c, root: f.full(dir)}, nil
}

// Open opens the named file or directory for reading.
func (f *FS) Open(name string) (fs.File, error) {
	file, err := f.open(nil, "open", name) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	return file, nil
}

// OpenContext is Open with a context. It costs one round trip.
func (f *FS) OpenContext(ctx context.Context, name string) (pfs.File, error) {
	file, err := f.open(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

func (f *FS) open(ctx context.Context, op, name string) (*File, error) {
	ctx, err := f.c.begin(ctx, op, name)
	if err != nil {
		return nil, err
	}
	if err := check(op, name); err != nil {
		return nil, err
	}
	h, err := f.c.cl.Open(ctx, f.full(name))
	if err != nil {
		return nil, f.c.pathError(op, name, err)
	}
	return &File{
		c:    f.c,
		name: name,
		h:    h,
		info: infoOf(baseName(name), &h.Info, f.c.cl.VolumeSerial()),
	}, nil
}
