package smb

import (
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/dcerpc"
	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// ipcShare is the share that carries named pipes, used to list shares.
const ipcShare = "IPC$"

// Share types from a server's share list (MS-SRVS section 2.2.2.4), as
// found in [Share].Type. The low 28 bits give the kind; the high bits are
// flags.
const (
	ShareDisk      uint32 = client.ShareTypeDisk
	SharePrinter   uint32 = client.ShareTypePrint
	ShareDevice    uint32 = client.ShareTypeDevice
	ShareIPC       uint32 = client.ShareTypeIPC
	ShareSpecial   uint32 = client.ShareTypeSpecial
	ShareTemporary uint32 = client.ShareTypeTemp
)

// Share describes one share of a server. On an FS opened without a share
// in its URL, the entries of ReadDir(".") are shares, and their
// Info().Sys() returns a *Share.
type Share struct {
	// Name is the share name, the first element of paths below it.
	Name string

	// Remark is the server's description of the share; often empty.
	Remark string

	// Type is the share type: ShareDisk, possibly with [ShareTemporary].
	Type uint32
}

// maxShares bounds the shares one link keeps connected in host mode. When
// a new share would pass it, the least recently used share without open
// files or calls in progress is disconnected.
const maxShares = 64

// errTooManyShares reports that maxShares shares are in use at once.
var errTooManyShares = fmt.Errorf("smb: more than %d shares in use at once; close files on other shares first", maxShares)

// shareConn is a share connected in host mode, or a connection under way.
type shareConn struct {
	ready chan struct{} // closed once cl and err are set
	tree  *session.Tree
	cl    *client.Client
	err   error

	// Guarded by core.mu.
	refs int    // calls and open files using the share
	used uint64 // core.tick at the last use
}

// place is where an FS path lives: the client of its share, the path in
// the share and the directory in the share that links must stay in.
type place struct {
	cl *client.Client

	// root is the FS root as a path in the share ("." for the share root).
	root string

	// path is the path in the share.
	path string

	// share is the share name in host mode, else "".
	share string

	// release ends the use of a host-mode share; it is safe to call more
	// than once.
	release func()
}

// target returns the place on k of the FS path full (already joined with
// the FS root, root). In host mode the first element of full names the
// share, which is connected on first use. The caller must call release
// when it stops using the client, which for an open file is at Close.
func (c *core) target(ctx context.Context, k *link, root, full string) (place, error) {
	if !c.host {
		return place{cl: k.cl, root: root, path: full, release: func() {}}, nil
	}
	share, p, _ := strings.Cut(full, "/")
	if p == "" {
		p = "."
	}
	_, base, _ := strings.Cut(root, "/")
	if base == "" {
		base = "."
	}
	if strings.ContainsAny(share, `*?"<>|`) {
		return place{}, gofs.ErrInvalid
	}
	cl, release, err := c.share(ctx, k, share)
	if err != nil {
		return place{}, err
	}
	return place{cl: cl, root: base, path: p, share: share, release: release}, nil
}

// share returns the client of the named share on k, connecting it when it
// is not connected yet, and the function that ends this use of it.
// Concurrent callers wait for one connection. A failure is not kept: the
// next call tries again.
func (c *core) share(ctx context.Context, k *link, name string) (*client.Client, func(), error) {
	key := strings.ToLower(name) // share names are case-insensitive
	c.mu.Lock()
	sc := k.shares[key]
	if sc == nil {
		if len(k.shares) >= maxShares && !c.evictShare(k) {
			c.mu.Unlock()
			return nil, nil, errTooManyShares
		}
		sc = &shareConn{ready: make(chan struct{})}
		k.shares[key] = sc
		sc.refs++
		c.mu.Unlock()
		// Other callers wait for this connect, so it must not end with
		// this caller's context: it runs within DialTimeout and stops when
		// the FS closes.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.dialTimeout)
		stop := context.AfterFunc(c.closeCtx, cancel)
		sc.tree, sc.cl, sc.err = c.connectShare(cctx, k, name)
		stop()
		cancel()
		if sc.err != nil {
			c.mu.Lock()
			if k.shares[key] == sc {
				delete(k.shares, key)
			}
			c.mu.Unlock()
		}
		close(sc.ready)
	} else {
		sc.refs++
		c.mu.Unlock()
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			c.mu.Lock()
			sc.refs--
			c.tick++
			sc.used = c.tick
			c.mu.Unlock()
		})
	}
	select {
	case <-sc.ready:
		if sc.err != nil {
			release()
			return nil, nil, sc.err
		}
		return sc.cl, release, nil
	case <-ctx.Done():
		release()
		return nil, nil, ctx.Err()
	case <-c.done:
		release()
		return nil, nil, gofs.ErrClosed
	}
}

// evictShare disconnects the least recently used connected share of k that
// nothing uses, and reports whether there was one. The caller holds c.mu.
func (c *core) evictShare(k *link) bool {
	var (
		key string
		lru *shareConn
	)
	for n, sc := range k.shares {
		select {
		case <-sc.ready:
		default:
			continue // still connecting
		}
		if sc.refs == 0 && (lru == nil || sc.used < lru.used) {
			key, lru = n, sc
		}
	}
	if lru == nil {
		return false
	}
	delete(k.shares, key)
	if !c.closed.Load() && lru.tree != nil {
		// Started under mu, as in install, so Close never sees the
		// WaitGroup grow while it waits.
		t := lru.tree
		c.wg.Go(func() { c.disconnect(t) })
	}
	return true
}

// connectShare connects a disk share on the current session. When an
// anonymous or guest session is refused, it logs in with credentials from
// the provider and tries again (see login.upgrade).
func (c *core) connectShare(ctx context.Context, k *link, name string) (*session.Tree, *client.Client, error) {
	c.mu.Lock()
	sess, weak := k.sess, k.weak
	c.mu.Unlock()
	t, err := sess.TreeConnect(ctx, c.l.host, name)
	if err != nil {
		refused := &loginError{stage: "share", err: err, weak: weak}
		if !weak || !retryable(refused, true) {
			return nil, nil, shareError(name, err)
		}
		if k.changed {
			// No credentials go to a server that changed (see dialLink).
			return nil, nil, fmt.Errorf("%w: %w", ErrServerChanged, shareError(name, err))
		}
		if t, err = c.upgrade(ctx, k, sess, name, refused); err != nil {
			return nil, nil, err
		}
	}
	if t.Type != wire.ShareTypeDisk {
		c.disconnect(t)
		return nil, nil, fmt.Errorf("smb: %q is not a disk share: %w", name, gofs.ErrNotExist)
	}
	cl, err := client.New(ctx, t, c.cfg)
	if err != nil {
		c.disconnect(t)
		return nil, nil, err
	}
	return t, cl, nil
}

// shareError names the share in a tree connect failure.
func shareError(name string, err error) error {
	var se *session.StatusError
	if errors.As(err, &se) && se.Status == wire.StatusBadNetworkName {
		return fmt.Errorf("smb: share %q not found: %w", name, convert(err))
	}
	return err
}

// upgrade logs in on k with credentials after its weak session, failed,
// was refused share, and returns a tree for share on the new session,
// which then serves every share connected later. Concurrent upgrades ask
// the provider once: a caller that finds the session already replaced
// uses the new one.
//
// The wait for another upgrade, including its prompt, and the login itself
// fall under DialTimeout and end when ctx or the FS ends.
func (c *core) upgrade(ctx context.Context, k *link, failed *session.Session, share string, refused error) (*session.Tree, error) {
	ctx, cancel := context.WithTimeout(ctx, c.dialTimeout)
	defer cancel()
	stop := context.AfterFunc(c.closeCtx, cancel)
	defer stop()
	select {
	case c.upSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, gofs.ErrClosed
	}
	defer func() { <-c.upSem }()
	c.mu.Lock()
	cur := k.sess
	c.mu.Unlock()
	if cur != failed {
		t, err := cur.TreeConnect(ctx, c.l.host, share)
		if err != nil {
			return nil, shareError(share, err)
		}
		return t, nil
	}
	if err := c.upgradeRefusal(); err != nil {
		return nil, err
	}
	s, t, sent, err := c.l.upgrade(ctx, k.conn, k.remote, share, refused)
	if err != nil {
		// Only a refusal the server gave after a response went out is
		// remembered. A plain "no provider" answer, a declined prompt, a
		// refused charge (ErrReloginLimit, which would lock the user out
		// for a window after the budget has long recovered), an error from
		// the provider and a deadline or cancellation of the caller or of
		// the upgrade itself say nothing about the server: a slow prompt
		// must not lock the user out. The relogin budget bounds the cost
		// of the credentials sent meanwhile.
		if sent && ctx.Err() == nil && serverRefusal(err) {
			c.mu.Lock()
			c.upErr, c.upErrAt = err, time.Now()
			c.mu.Unlock()
		}
		return nil, err
	}
	c.mu.Lock()
	k.sess, k.weak = s, weakSession(s)
	k.sessions = append(k.sessions, s)
	c.mu.Unlock()
	if !weakSession(s) {
		c.signed.Store(true)
	}
	return t, nil
}

// serverRefusal reports whether err is a login the server refused: a
// failed login status or a guest session in place of a user login. Context
// errors and errors from the credentials provider are not.
func serverRefusal(err error) bool {
	if errors.Is(err, ErrReloginLimit) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, errInsecureGuest) {
		return true
	}
	var e *Error
	return errors.As(err, &e) && isAuthStatus(wire.Status(e.Status))
}

// upgradeRefusal returns the error of the last upgrade the server refused
// for good, while it is younger than reloginWindow. Callers that waited
// behind that upgrade, and later ones, get it instead of running their own
// credentials loop.
func (c *core) upgradeRefusal() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.upErr != nil && time.Since(c.upErrAt) < reloginWindow {
		return c.upErr
	}
	return nil
}

// disconnect sends TREE_DISCONNECT for t, bounded by closeTimeout.
func (c *core) disconnect(t *session.Tree) {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	_ = t.Disconnect(ctx)
}

// errNoShareList marks servers that do not offer the share list.
var errNoShareList = fmt.Errorf("smb: the server does not list its shares; put the share in the URL: %w", errors.ErrUnsupported)

// listShares returns the server's disk shares as directory entries,
// sorted by name. Names ending in "$" and shares flagged special are left
// out unless Options.HiddenShares is set.
func (c *core) listShares(ctx context.Context, k *link) ([]fs.DirEntry, error) {
	c.mu.Lock()
	ipc, sess, weak := k.ipc, k.sess, k.weak
	c.mu.Unlock()
	shares, err := c.listOnce(ctx, ipc)
	var se *session.StatusError
	if err != nil && weak && errors.As(err, &se) && se.Status == wire.StatusAccessDenied {
		if k.changed {
			return nil, fmt.Errorf("%w: %w", ErrServerChanged, convert(err))
		}
		var t *session.Tree
		t, err = c.upgrade(ctx, k, sess, ipcShare, &loginError{stage: "share", err: err, weak: true})
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		if k.sess == t.Session() {
			k.ipc = t
		}
		c.mu.Unlock()
		shares, err = c.listOnce(ctx, t)
	}
	if err != nil {
		return nil, shareListError(err)
	}
	out := make([]fs.DirEntry, 0, len(shares))
	known := make(map[string]Share, len(shares))
	for _, s := range shares {
		hidden := strings.HasSuffix(s.Name, "$") || s.Type&ShareSpecial != 0
		if s.Type&client.ShareTypeKind != ShareDisk || s.Name == "" || (hidden && !c.hidden) ||
			s.Name == "." || s.Name == ".." || check("readdir", s.Name) != nil || strings.Contains(s.Name, "/") {
			continue
		}
		sh := Share{Name: s.Name, Remark: s.Remark, Type: s.Type}
		known[strings.ToLower(s.Name)] = sh
		out = append(out, shareEntry{&shareInfo{name: s.Name, s: sh}})
	}
	c.mu.Lock()
	c.known = known
	c.mu.Unlock()
	// A stable sort keeps the first of two entries with the same name.
	slices.SortStableFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	out = slices.CompactFunc(out, func(a, b fs.DirEntry) bool { return a.Name() == b.Name() })
	return out, nil
}

// listOnce asks the srvsvc pipe on ipc for the share list, within
// CallTimeout for the whole exchange. A server that keeps answering
// STATUS_PENDING would otherwise hold each pipe request for eight times
// CallTimeout. Samba does that when its RPC service fails to start, and a
// share list is not worth minutes of waiting.
func (c *core) listOnce(ctx context.Context, ipc *session.Tree) ([]client.Share, error) {
	d := c.sessCfg.CallTimeout
	if d <= 0 {
		return client.ListShares(ctx, ipc, c.log)
	}
	lctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	shares, err := client.ListShares(lctx, ipc, c.log)
	if err != nil && ctx.Err() == nil && errors.Is(lctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("smb: share list not answered within %v: %w", d, session.ErrTimeout)
	}
	return shares, err
}

// shareListError marks the failures that mean the server has no share
// list to offer: no srvsvc pipe, no srvsvc interface, or no NetrShareEnum.
func shareListError(err error) error {
	var se *session.StatusError
	var fault *dcerpc.FaultError
	switch {
	case errors.As(err, &se) && (se.Status == wire.StatusObjectNameNotFound || se.Status == wire.StatusNotSupported):
	case errors.Is(err, dcerpc.ErrBindRejected), errors.As(err, &fault):
	default:
		return err
	}
	return fmt.Errorf("%w (%w)", errNoShareList, convert(err))
}

// shareInfo is the FileInfo of the host root (with an empty [Share]) and of
// share roots in host mode. Both are synthetic directories with no times,
// so a share reads the same in the root listing and in Stat.
type shareInfo struct {
	name string
	s    Share
}

var _ fs.TypedFileInfo = (*shareInfo)(nil)

// rootInfo returns the info of the host root, named name.
func rootInfo(name string) *shareInfo { return &shareInfo{name: name} }

// shareRootInfo returns the info of a share root, named name, with what
// the last share listing said about the share.
func (c *core) shareRootInfo(name, share string) *shareInfo {
	c.mu.Lock()
	s, ok := c.known[strings.ToLower(share)]
	c.mu.Unlock()
	if !ok {
		s = Share{Name: share, Type: ShareDisk}
	}
	return &shareInfo{name: name, s: s}
}

func (si *shareInfo) Name() string        { return si.name }
func (si *shareInfo) Size() int64         { return 0 }
func (si *shareInfo) Mode() gofs.FileMode { return gofs.ModeDir | 0o555 }
func (si *shareInfo) ModTime() time.Time  { return time.Time{} }
func (si *shareInfo) IsDir() bool         { return true }
func (si *shareInfo) FSType() string      { return kind }
func (si *shareInfo) String() string      { return fs.FormatFileInfo(si) }

// Sys returns a copy of the [*Share], or nil for the host root.
func (si *shareInfo) Sys() any {
	if si.s.Name == "" {
		return nil
	}
	s := si.s
	return &s
}

// shareEntry adapts a shareInfo to [io/fs.DirEntry].
type shareEntry struct{ info *shareInfo }

func (e shareEntry) Name() string                 { return e.info.Name() }
func (e shareEntry) IsDir() bool                  { return true }
func (e shareEntry) Type() gofs.FileMode          { return gofs.ModeDir }
func (e shareEntry) Info() (gofs.FileInfo, error) { return e.info, nil }
func (e shareEntry) String() string               { return fs.FormatDirEntry(e) }
