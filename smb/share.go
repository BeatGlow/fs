package smb

import (
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"slices"
	"strings"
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

	// Type is the share type: ShareDisk, possibly with ShareTemporary.
	Type uint32
}

// shareConn is a share connected in host mode, or a connection under way.
type shareConn struct {
	ready chan struct{} // closed once cl and err are set
	tree  *session.Tree
	cl    *client.Client
	err   error
}

// target returns the client on k that serves the FS path full (already
// joined with the FS root) and the path inside its share. In host mode the
// first element of full names the share, which is connected on first use,
// and share is that name.
func (c *core) target(ctx context.Context, k *link, full string) (cl *client.Client, p, share string, err error) {
	if !c.host {
		return k.cl, full, "", nil
	}
	share, p, _ = strings.Cut(full, "/")
	if p == "" {
		p = "."
	}
	if strings.ContainsAny(share, `*?"<>|`) {
		return nil, "", "", gofs.ErrInvalid
	}
	cl, err = c.share(ctx, k, share)
	return cl, p, share, err
}

// share returns the client of the named share on k, connecting it when it
// is not connected yet. Concurrent callers wait for one connection. A
// failure is not kept: the next call tries again.
func (c *core) share(ctx context.Context, k *link, name string) (*client.Client, error) {
	key := strings.ToLower(name) // share names are case-insensitive
	c.mu.Lock()
	sc := k.shares[key]
	if sc == nil {
		sc = &shareConn{ready: make(chan struct{})}
		k.shares[key] = sc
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
			delete(k.shares, key)
			c.mu.Unlock()
		}
		close(sc.ready)
	} else {
		c.mu.Unlock()
	}
	select {
	case <-sc.ready:
		return sc.cl, sc.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, gofs.ErrClosed
	}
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
func (c *core) upgrade(ctx context.Context, k *link, failed *session.Session, share string, refused error) (*session.Tree, error) {
	c.upMu.Lock()
	defer c.upMu.Unlock()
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
	s, t, err := c.l.upgrade(ctx, k.conn, share, refused)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	k.sess, k.weak = s, weakSession(s)
	k.sessions = append(k.sessions, s)
	c.mu.Unlock()
	return t, nil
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

// shareInfo is the FileInfo of the host root (with an empty Share) and of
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

// Sys returns a copy of the *Share, or nil for the host root.
func (si *shareInfo) Sys() any {
	if si.s.Name == "" {
		return nil
	}
	s := si.s
	return &s
}

// shareEntry adapts a shareInfo to fs.DirEntry.
type shareEntry struct{ info *shareInfo }

func (e shareEntry) Name() string                 { return e.info.Name() }
func (e shareEntry) IsDir() bool                  { return true }
func (e shareEntry) Type() gofs.FileMode          { return gofs.ModeDir }
func (e shareEntry) Info() (gofs.FileInfo, error) { return e.info, nil }
func (e shareEntry) String() string               { return fs.FormatDirEntry(e) }
