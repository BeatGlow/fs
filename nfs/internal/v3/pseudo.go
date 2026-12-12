package v3

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// maxPseudoNodes bounds the directories of the synthetic tree. The export
// list is bounded by MaxExports paths of MNTPATHLEN bytes each, which could
// name hundreds of thousands of directories; a real server has far fewer.
const maxPseudoNodes = 4096

// pseudoPrefix starts every synthetic file handle.
const pseudoPrefix = "\x00fs-nfs3-pseudo\x00"

// pseudoFSID is the file system ID of the synthetic directories. NFSv3
// servers report the second element as 0, so no real file system matches.
var pseudoFSID = [2]uint64{0, 1}

// pseudoTree is a read-only directory tree built from the export paths of a
// server that refuses to mount "/", the way an NFSv4 server shows a pseudo
// file system. Its directories are the path prefixes of the exports; an
// export itself is where the real file system starts.
//
// The tree never changes after it is built, except for the mount state of
// each export, which is atomic.
type pseudoTree struct {
	rootNode *pseudoNode
	byHandle map[string]*pseudoNode
	nodes    []*pseudoNode // creation order
	created  time.Time
}

type pseudoNode struct {
	path   string // absolute, "/" for the root
	name   string // last element, "" for the root
	id     uint64
	handle []byte
	kids   map[string]*pseudoNode
	order  []*pseudoNode // kids by name

	// mnt is set for an export, which is a leaf: names below it belong to
	// the server.
	mnt *exportMount
}

// exportMount is the lazily made mount of one export. fh is set once the
// export is mounted; sem has capacity 1 and serializes the MNT call, so
// callers that wait for it can still give up with their context and no
// lock is held across the call.
type exportMount struct {
	fh  atomic.Pointer[[]byte]
	sem chan struct{}
}

// newPseudoTree builds the tree for exports. It skips paths a server must
// not send (see [validExportPath]), repeated paths, paths below another
// export, and whatever would take the tree past [maxPseudoNodes]. It returns
// nil when nothing is left.
func newPseudoTree(exports []nfs3.Export, now time.Time) *pseudoTree {
	paths := make([]string, 0, len(exports))
	for _, e := range exports {
		if validExportPath(e.Dir) {
			paths = append(paths, e.Dir)
		}
	}
	// A path sorts after each of its prefixes, so an export comes before the
	// paths below it.
	slices.Sort(paths)
	paths = slices.Compact(paths)

	t := &pseudoTree{byHandle: make(map[string]*pseudoNode), created: now}
	t.rootNode = t.newNode("/", "")
	exported := 0
	for _, p := range paths {
		if t.add(p) {
			exported++
		}
	}
	if exported == 0 {
		return nil
	}
	for _, n := range t.nodes {
		n.order = make([]*pseudoNode, 0, len(n.kids))
		for _, k := range n.kids {
			n.order = append(n.order, k)
		}
		slices.SortFunc(n.order, func(a, b *pseudoNode) int { return strings.Compare(a.name, b.name) })
	}
	return t
}

// add inserts the export p and reports whether it did. It refuses a path
// below another export, one that is already in the tree, and one that would
// take the tree past [maxPseudoNodes].
func (t *pseudoTree) add(p string) bool {
	comps := strings.Split(p[1:], "/")
	n, fresh := t.rootNode, 0
	for i, c := range comps {
		k := n.kids[c]
		if k == nil {
			fresh = len(comps) - i
			break
		}
		if k.mnt != nil {
			return false
		}
		n = k
	}
	if fresh == 0 || len(t.nodes)+fresh > maxPseudoNodes {
		return false
	}
	n = t.rootNode
	for _, c := range comps {
		k := n.kids[c]
		if k == nil {
			k = t.newNode(strings.TrimSuffix(n.path, "/")+"/"+c, c)
			if n.kids == nil {
				n.kids = make(map[string]*pseudoNode)
			}
			n.kids[c] = k
		}
		n = k
	}
	n.mnt = &exportMount{sem: make(chan struct{}, 1)}
	return true
}

func (t *pseudoTree) newNode(p, name string) *pseudoNode {
	h := append([]byte(pseudoPrefix), p...)
	if len(h) <= nfs3.MaxHandle {
		h = append(h, make([]byte, nfs3.MaxHandle+1-len(h))...)
	}
	n := &pseudoNode{path: p, name: name, id: uint64(len(t.nodes)) + 1, handle: h}
	t.nodes = append(t.nodes, n)
	t.byHandle[string(h)] = n
	return n
}

// validExportPath reports whether p, an export path from the server, is
// something the tree can hold: absolute and clean, not the root, valid UTF-8,
// within MNTPATHLEN, with no NUL and with every element a usable name.
func validExportPath(p string) bool {
	if len(p) > nfs3.MNTPATHLEN || len(p) < 2 || p[0] != '/' || path.Clean(p) != p || !utf8.ValidString(p) {
		return false
	}
	for c := range strings.SplitSeq(p[1:], "/") {
		if c == "." || c == ".." || nfs3.ValidName(c) != nil {
			return false
		}
	}
	return true
}

// root returns the entry of the synthetic root.
func (t *pseudoTree) root() proto.Entry {
	return proto.Entry{Handle: bytes.Clone(t.rootNode.handle), Attr: t.attr(t.rootNode)}
}

// attr returns the synthetic attributes of n: a read-only directory.
func (t *pseudoTree) attr(n *pseudoNode) proto.Attr {
	return proto.Attr{
		Type:   proto.TypeDir,
		Mode:   0o555,
		FileID: n.id,
		NLink:  2 + uint32(len(n.kids)), //nolint:gosec // bounded by maxPseudoNodes
		Owner:  "0",
		Group:  "0",
		ATime:  t.created,
		MTime:  t.created,
		CTime:  t.created,
		FSID:   pseudoFSID,
	}
}

// readDir lists n after cookie. The cookie of an entry is its position
// counting from 1, and the whole listing is one page.
func (t *pseudoTree) readDir(n *pseudoNode, cookie uint64) []proto.DirEntry {
	var out []proto.DirEntry
	for i, k := range n.order {
		ck := uint64(i) + 1 //nolint:gosec // i >= 0
		if ck <= cookie {
			continue
		}
		a := t.attr(k)
		out = append(out, proto.DirEntry{Name: k.name, Cookie: ck, Handle: bytes.Clone(k.handle), Attr: &a})
	}
	return out
}

// mounted returns the paths of the exports that were mounted.
func (t *pseudoTree) mounted() []string {
	var out []string
	for _, n := range t.nodes {
		if n.mnt != nil && n.mnt.fh.Load() != nil {
			out = append(out, n.path)
		}
	}
	return out
}

// pseudoNode returns the synthetic directory h names, or nil for a handle
// from the server. A server handle has at most [nfs3.MaxHandle] bytes and
// every synthetic one has more, so they never collide.
func (c *Client) pseudoNode(h proto.Handle) *pseudoNode {
	if c.pseudo == nil || len(h) <= nfs3.MaxHandle {
		return nil
	}
	return c.pseudo.byHandle[string(h)]
}

// target resolves the handle of an operation. A handle of an export node,
// which ReadDir of the pseudo root hands out, is an alias of the export's
// real root: target mounts the export and returns the real handle, so every
// operation, GetAttr included, then acts on the server's directory. For a
// handle of any other synthetic directory it returns that node, and for a
// server handle just h.
func (c *Client) target(ctx context.Context, h proto.Handle) (proto.Handle, *pseudoNode, error) {
	n := c.pseudoNode(h)
	if n == nil || n.mnt == nil {
		return h, n, nil
	}
	fh, err := c.mountExport(ctx, n)
	if err != nil {
		return nil, nil, err
	}
	return fh, nil, nil
}

// pseudoRoot returns the tree to serve when MNT of "/" failed with
// mountErr, or nil when the failure is no reason for one: the export is not
// "/", the failure is not a refusal by the MOUNT service, the server sends no
// export list, or the list holds no usable path.
func pseudoRoot(ctx context.Context, cfg proto.Config, port uint16, mountErr error) *pseudoTree {
	var se *proto.StatusError
	if cfg.Export != "/" || !errors.As(mountErr, &se) {
		return nil
	}
	exports, err := listExports(ctx, cfg, port)
	if err != nil {
		cfg.Logger.Debug(ctx, "nfs: EXPORT failed after MNT of / was refused", slog.Any(logx.KeyErr, err))
		return nil
	}
	t := newPseudoTree(exports, time.Now())
	if t == nil {
		cfg.Logger.Debug(ctx, "nfs: server exports no usable path", slog.Int("exports", len(exports)))
	}
	return t
}

// lookupPseudo resolves name in the synthetic directory n. It returns the
// next synthetic directory, or nil when name is an export, which it mounts
// and whose real root handle it returns.
func (c *Client) lookupPseudo(ctx context.Context, n *pseudoNode, name string) (proto.Entry, *pseudoNode, error) {
	k := n.kids[name]
	if k == nil {
		return proto.Entry{}, nil, pseudoError("LOOKUP", proto.StatusNoEnt, "NFS3ERR_NOENT", name)
	}
	if k.mnt == nil {
		return proto.Entry{Name: name, Handle: bytes.Clone(k.handle), Attr: c.pseudo.attr(k)}, k, nil
	}
	fh, err := c.mountExport(ctx, k)
	if err != nil {
		return proto.Entry{}, nil, err
	}
	attr, err := c.GetAttr(ctx, fh)
	if err != nil {
		return proto.Entry{}, nil, err
	}
	return proto.Entry{Name: name, Handle: bytes.Clone(fh), Attr: attr}, nil, nil
}

// mountExport returns the root handle of the export n, mounting it with MNT
// the first time. A failed mount is not remembered.
func (c *Client) mountExport(ctx context.Context, n *pseudoNode) ([]byte, error) {
	m := n.mnt
	if fh := m.fh.Load(); fh != nil {
		return *fh, nil
	}
	ctx = ctxOrBackground(ctx)
	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-m.sem }()
	if fh := m.fh.Load(); fh != nil {
		return *fh, nil
	}
	if c.closed.Load() {
		return nil, errClosed
	}
	fh, err := mount(ctx, c.cfg, c.mountPort, n.path)
	if err != nil {
		return nil, err
	}
	m.fh.Store(&fh)
	if c.closed.Load() {
		// Close may have listed the mounted exports before the store.
		umount(context.WithoutCancel(ctx), c.cfg, c.mountPort, n.path)
		return nil, errClosed
	}
	c.learnLimits(ctx, fh)
	return fh, nil
}

// learnLimits takes the transfer sizes from FSINFO on a freshly mounted
// export. The pseudo root has none, so the sizes start at the defaults. A
// failure leaves them as they are.
func (c *Client) learnLimits(ctx context.Context, fh []byte) {
	var info *nfs3.FSINFO3resok
	err := c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		info, err = nfs3.Fsinfo(ctx, rpc, fh)
		return err
	})
	if err != nil {
		c.cfg.Logger.Debug(ctx, "nfs: FSINFO of a mounted export failed", slog.Any(logx.KeyErr, err))
		return
	}
	c.setLimits(uint32(info.Rtmax), uint32(info.Rtpref))
}

// pseudoError is the error for an operation that a synthetic directory does
// not take, with the status a real directory gets. The optional name is the
// path component involved.
func pseudoError(op string, status uint32, text string, name ...string) error {
	e := &proto.StatusError{Version: version, Op: op, Status: status, Text: text}
	if len(name) > 0 {
		e.Name = name[0]
	}
	return e
}
