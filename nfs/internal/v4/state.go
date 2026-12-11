package v4

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// changeAttr asks for the change attribute, which tells whether a file
// is the same after its open state was lost.
var changeAttr = nfs4.MustRequest(nfs4.FATTR4_CHANGE)

const (
	minRenewInterval = 100 * time.Millisecond
	maxNames         = 16384
)

// newOwnerBase returns a string that identifies this client to the server
// and differs for every [Dial].
func newOwnerBase() (string, error) {
	var r [16]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", fmt.Errorf("v4: random owner: %w", err)
	}
	host, _ := os.Hostname()
	if len(host) > 64 {
		host = host[:64]
	}
	return "github.com/BeatGlow/fs nfs client " + host + " " + hex.EncodeToString(r[:]), nil
}

// nameKey says where a file handle was found: needed to open on 4.0, which
// can only open a file by name below its directory.
type nameKey struct {
	parent proto.Handle
	name   string
}

// nameCache remembers the directory and name of handles that LOOKUP and
// READDIR returned. It is bounded; when full it starts over.
type nameCache struct {
	mu sync.Mutex
	m  map[string]nameKey
}

func (n *nameCache) put(parent proto.Handle, name string, h proto.Handle) {
	if len(h) == 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil || len(n.m) >= maxNames {
		n.m = make(map[string]nameKey)
	}
	n.m[string(h)] = nameKey{parent: parent, name: name}
}

func (n *nameCache) get(h proto.Handle) (nameKey, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	k, ok := n.m[string(h)]
	return k, ok
}

// ---- NFSv4.0 client ID and lease ----

// establish40 runs SETCLIENTID and SETCLIENTID_CONFIRM. The new client ID
// invalidates every open state, so it advances the state epoch.
func (c *Client) establish40(ctx context.Context) error {
	var verf [nfs4.NFS4_VERIFIER_SIZE]byte
	if _, err := rand.Read(verf[:]); err != nil {
		return fmt.Errorf("v4: random verifier: %w", err)
	}
	res, err := c.do(ctx, new(nfs4.Compound).SetClientID(verf, []byte(c.ownerBase)))
	if err != nil {
		return err
	}
	ok, err := res.SetClientID(0)
	if err != nil {
		return c.statusError(err, "")
	}
	res, err = c.do(ctx, new(nfs4.Compound).SetClientIDConfirm(uint64(ok.Clientid), ok.SetclientidConfirm))
	if err != nil {
		return err
	}
	if err := res.StatusOnly2(0, nfs4.OP_SETCLIENTID_CONFIRM); err != nil {
		return c.statusError(err, "")
	}
	c.cid.Store(uint64(ok.Clientid))
	c.epoch.Add(1)
	return nil
}

// reestablish40 replaces the client ID that failed, unless another
// goroutine already has.
func (c *Client) reestablish40(ctx context.Context, failed uint64) error {
	c.cmu.Lock()
	defer c.cmu.Unlock()
	if c.cid.Load() != failed {
		return nil
	}
	c.cfg.Logger.Warn(ctx, "nfs: server forgot the client ID; establishing a new one")
	return c.establish40(ctx)
}

// renewLoop sends RENEW when nothing else has reached the server for a
// third of the lease. Any other request renews the lease, so a busy
// client sends none.
func (c *Client) renewLoop(ctx context.Context, interval time.Duration) {
	defer c.bg.Done()
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		idle := time.Since(time.Unix(0, c.lastUse.Load()))
		if idle < interval {
			timer.Reset(interval - idle)
			continue
		}
		if err := c.renew40(ctx); err != nil && ctx.Err() == nil {
			c.cfg.Logger.Warn(ctx, "nfs: lease renewal failed", slog.Any(logx.KeyErr, err))
		}
		timer.Reset(interval)
	}
}

func (c *Client) renew40(ctx context.Context) error {
	cid := c.cid.Load()
	res, err := c.do(ctx, new(nfs4.Compound).Renew(cid))
	if err != nil {
		return err
	}
	err = res.StatusOnly2(0, nfs4.OP_RENEW)
	if err == nil {
		return nil
	}
	if clientGone(statusOf(err)) {
		return c.reestablish40(ctx, cid)
	}
	return c.statusError(err, "")
}

func statusOf(err error) nfs4.Nfsstat4 {
	var oe *nfs4.OpError
	if errors.As(err, &oe) {
		return oe.Status
	}
	return nfs4.NFS4_OK
}

func clientGone(st nfs4.Nfsstat4) bool {
	return st == nfs4.NFS4ERR_STALE_CLIENTID || st == nfs4.NFS4ERR_EXPIRED
}

// isStateError reports whether err says the stateid or client ID the
// request used is no longer valid.
func isStateError(err error) bool {
	var se *proto.StatusError
	if !errors.As(err, &se) {
		return false
	}
	switch nfs4.Nfsstat4(se.Status) { //nolint:gosec // statuses are small
	case nfs4.NFS4ERR_BAD_STATEID, nfs4.NFS4ERR_STALE_STATEID, nfs4.NFS4ERR_OLD_STATEID,
		nfs4.NFS4ERR_EXPIRED, nfs4.NFS4ERR_STALE_CLIENTID, nfs4.NFS4ERR_ADMIN_REVOKED:
		return true
	}
	return false
}

// ---- open files ----

// ErrStateLost is wrapped by errors for reads on a file whose open state
// the server lost and that could not be opened again.
var ErrStateLost = errors.New("v4: open state lost")

// openFile is a file opened with OPEN. Reads use its stateid. When the
// server loses the state (a new client ID, an expired lease, a restart),
// the next read opens the file again, as long as it is still the same file.
type openFile struct {
	c      *Client
	fh     proto.Handle
	parent proto.Handle // 4.0 only: OPEN names the file below its directory
	name   string

	mu     sync.Mutex // guards everything below and serializes (re)opening
	owner  []byte
	seqid  uint32 // 4.0 open-owner sequence ID of the next operation
	state  nfs4.Stateid4
	epoch  uint64 // the client's state epoch when state was obtained
	stale  bool   // the server rejected state
	change uint64 // change attribute at the first open
	opened bool
	dead   error // a reopen failed for good
	closed bool
}

var _ proto.OpenFile = (*openFile)(nil)

// Open implements [proto.Backend]. It opens h for reading. On 4.0 it needs
// the directory and name h was found under; a handle that did not come
// from this client's LOOKUP or READDIR gets a stateless reader.
func (c *Client) Open(ctx context.Context, h proto.Handle) (proto.OpenFile, error) {
	f := &openFile{c: c, fh: h}
	if c.minor == 0 {
		k, ok := c.names.get(h)
		if !ok {
			return &statelessFile{c: c, h: h}, nil
		}
		f.parent, f.name = k.parent, k.name
	}
	f.owner = c.newOwner()
	f.mu.Lock()
	err := f.open(ctx)
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	c.omu.Lock()
	if c.opensClosed {
		// Close has taken its snapshot of the open files, so nothing would
		// close this one. Do it here.
		c.omu.Unlock()
		if err := f.Close(ctx); err != nil {
			c.cfg.Logger.Debug(ctx, "nfs: closing a file opened while closing", slog.Any(logx.KeyErr, err))
		}
		return nil, fmt.Errorf("v4: open: %w", fs.ErrClosed)
	}
	if c.opens == nil {
		c.opens = make(map[*openFile]struct{})
	}
	c.opens[f] = struct{}{}
	c.omu.Unlock()
	return f, nil
}

func (c *Client) newOwner() []byte {
	return []byte(fmt.Sprintf("%s/%d", c.ownerBase, c.ownerSeq.Add(1)))
}

func (c *Client) clientID() uint64 {
	if c.sess != nil {
		return c.sess.ClientID()
	}
	return c.cid.Load()
}

// seqCounts reports whether the server counted an open-owner request that
// ended with st: all replies do, except the ones that mean the request
// was not taken up (RFC 7530 section 9.1.7).
func seqCounts(st nfs4.Nfsstat4) bool {
	switch st {
	case nfs4.NFS4ERR_BAD_SEQID, nfs4.NFS4ERR_STALE_CLIENTID, nfs4.NFS4ERR_STALE_STATEID,
		nfs4.NFS4ERR_BAD_STATEID, nfs4.NFS4ERR_BADXDR, nfs4.NFS4ERR_RESOURCE,
		nfs4.NFS4ERR_NOFILEHANDLE, nfs4.NFS4ERR_MOVED:
		return false
	}
	return true
}

// open sends OPEN (and OPEN_CONFIRM on 4.0 when asked). The caller holds
// f.mu. It is used for the first open and for reopening.
func (f *openFile) open(ctx context.Context) error {
	c := f.c
	epoch := c.epoch.Load()
	var ok *nfs4.OPEN4resok
	var change uint64
	var err error
	for attempt := 0; ; attempt++ {
		if c.minor > 0 {
			ok, change, err = f.openFH(ctx)
		} else {
			ok, change, err = f.openName(ctx)
		}
		if err == nil {
			break
		}
		// BAD_SEQID: our sequence ID and the server's disagree. The
		// open-owner is lost; start a new one.
		var se *proto.StatusError
		if c.minor == 0 && attempt == 0 && errors.As(err, &se) && nfs4.Nfsstat4(se.Status) == nfs4.NFS4ERR_BAD_SEQID { //nolint:gosec // small
			f.owner, f.seqid = c.newOwner(), 0
			continue
		}
		if attempt == 0 && c.minor == 0 && isStateError(err) {
			// The client ID is gone: get a new one, then try again.
			if rerr := c.reestablish40(ctx, c.cid.Load()); rerr != nil {
				return rerr
			}
			epoch = c.epoch.Load()
			continue
		}
		return err
	}
	if t := ok.Delegation.DelegationType; t != nfs4.OPEN_DELEGATE_NONE && t != nfs4.OPEN_DELEGATE_NONE_EXT {
		c.cfg.Logger.Warn(ctx, "nfs: server granted a delegation although the client has no callback", slog.String("type", t.String()))
	}
	if f.opened && change != f.change {
		return fmt.Errorf("v4: %q changed on the server while its open state was lost: %w", f.displayName(), errChanged)
	}
	f.change, f.opened = change, true
	f.state, f.epoch, f.stale = ok.Stateid, epoch, false
	return nil
}

func (f *openFile) displayName() string {
	if f.name != "" {
		return f.name
	}
	return fmt.Sprintf("handle %x", []byte(f.fh))
}

// openFH opens by file handle (4.1 and later).
func (f *openFile) openFH(ctx context.Context) (*nfs4.OPEN4resok, uint64, error) {
	c := f.c
	cp := new(nfs4.Compound).PutFH(f.fh).
		OpenRead(0, c.clientID(), f.owner, nfs4.CLAIM_FH, "", true).GetAttr(changeAttr)
	res, err := c.do(ctx, cp)
	if err != nil {
		return nil, 0, err
	}
	ok, err := res.Open(1)
	if err != nil {
		return nil, 0, c.statusError(err, f.name)
	}
	raw, err := res.GetAttr(2)
	if err != nil {
		return nil, 0, c.statusError(err, f.name)
	}
	a, err := nfs4.DecodeAttrs(raw)
	if err != nil {
		return nil, 0, fmt.Errorf("v4: open %q: %w", f.displayName(), err)
	}
	return ok, a.Change, nil
}

// openName opens by directory and name (4.0), confirming a new open-owner.
func (f *openFile) openName(ctx context.Context) (*nfs4.OPEN4resok, uint64, error) {
	c := f.c
	cp := new(nfs4.Compound).PutFH(f.parent).
		OpenRead(f.seqid, c.clientID(), f.owner, nfs4.CLAIM_NULL, f.name, false).GetFH().GetAttr(changeAttr)
	res, err := c.do(ctx, cp)
	if err != nil {
		return nil, 0, err
	}
	ok, err := res.Open(1)
	if len(res.Ops) > 1 && res.Ops[1].Resop == nfs4.OP_OPEN {
		if st := res.Ops[1].Opopen.Status; seqCounts(st) {
			f.seqid++
		}
	}
	if err != nil {
		return nil, 0, c.statusError(err, f.name)
	}
	fh, err := res.GetFH(2)
	if err != nil {
		return nil, 0, c.statusError(err, f.name)
	}
	if string(fh) != string(f.fh) {
		return nil, 0, fmt.Errorf("v4: %q is now a different file: %w", f.name, fs.ErrNotExist)
	}
	raw, err := res.GetAttr(3)
	if err != nil {
		return nil, 0, c.statusError(err, f.name)
	}
	a, err := nfs4.DecodeAttrs(raw)
	if err != nil {
		return nil, 0, fmt.Errorf("v4: open %q: %w", f.name, err)
	}
	if ok.Rflags&nfs4.OPEN4_RESULT_CONFIRM != 0 {
		cres, err := c.do(ctx, new(nfs4.Compound).PutFH(f.fh).OpenConfirm(ok.Stateid, f.seqid))
		if err != nil {
			return nil, 0, err
		}
		if len(cres.Ops) > 1 && cres.Ops[1].Resop == nfs4.OP_OPEN_CONFIRM {
			if st := cres.Ops[1].OpopenConfirm.Status; seqCounts(st) {
				f.seqid++
			}
		}
		st, err := cres.OpenConfirm(1)
		if err != nil {
			return nil, 0, c.statusError(err, f.name)
		}
		ok.Stateid = st
	}
	return ok, a.Change, nil
}

// stateid returns the stateid to read with, opening the file again first
// if the server's state is gone.
func (f *openFile) stateid(ctx context.Context) (nfs4.Stateid4, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nfs4.Stateid4{}, fs.ErrClosed
	}
	if f.dead != nil {
		return nfs4.Stateid4{}, f.dead
	}
	if f.stale || f.epoch != f.c.epoch.Load() {
		if err := f.open(ctx); err != nil {
			if ctx.Err() != nil || !permanent(err) {
				return nfs4.Stateid4{}, err
			}
			f.dead = fmt.Errorf("%w: %q: %w: %w", ErrStateLost, f.displayName(), err, fs.ErrClosed)
			return nfs4.Stateid4{}, f.dead
		}
	}
	return f.state, nil
}

// permanent reports whether a failed reopen will keep failing: the file is
// gone or changed, or access was withdrawn. Transport trouble and server
// delays are not permanent.
func permanent(err error) bool {
	var se *proto.StatusError
	if errors.As(err, &se) {
		return true
	}
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrInvalid) || errors.Is(err, errChanged)
}

var errChanged = errors.New("file changed")

// invalidate marks the state st as rejected by the server.
func (f *openFile) invalidate(st nfs4.Stateid4) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state == st {
		f.stale = true
	}
}

// ReadAt implements [proto.OpenFile].
func (f *openFile) ReadAt(ctx context.Context, p []byte, off int64) (int, bool, error) {
	if off < 0 {
		return 0, false, fmt.Errorf("v4: negative offset: %w", fs.ErrInvalid)
	}
	n := 0
	for n < len(p) {
		want := uint32(min(len(p)-n, int(f.c.maxRead)))            //nolint:gosec // bounded by maxRead
		data, eof, err := f.read(ctx, uint64(off)+uint64(n), want) //nolint:gosec // off >= 0
		if err != nil {
			return n, false, err
		}
		n += copy(p[n:], data)
		if eof {
			return n, true, nil
		}
		if len(data) == 0 {
			return n, false, fmt.Errorf("v4: read made no progress at offset %d: %w", off+int64(n), io.ErrNoProgress)
		}
	}
	return n, false, nil
}

const maxStateRetries = 3

func (f *openFile) read(ctx context.Context, off uint64, n uint32) ([]byte, bool, error) {
	var last error
	for range maxStateRetries {
		st, err := f.stateid(ctx)
		if err != nil {
			return nil, false, err
		}
		data, eof, err := f.c.readWith(ctx, f.fh, st, off, n)
		if err == nil || !isStateError(err) {
			return data, eof, err
		}
		last = err
		f.invalidate(st)
	}
	return nil, false, fmt.Errorf("%w: %q: %w: %w", ErrStateLost, f.displayName(), last, fs.ErrClosed)
}

// Close implements [proto.OpenFile]. It sends CLOSE unless the server has
// already forgotten the state. It is safe to call more than once.
func (f *openFile) Close(ctx context.Context) error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	st := f.state
	valid := f.dead == nil && !f.stale && f.epoch == f.c.epoch.Load()
	seqid := f.seqid
	f.mu.Unlock()
	f.c.omu.Lock()
	delete(f.c.opens, f)
	f.c.omu.Unlock()
	if !valid || f.c.closed.Load() {
		return nil
	}
	res, err := f.c.do(ctx, new(nfs4.Compound).PutFH(f.fh).Close(seqid, st))
	if err != nil {
		return err
	}
	if len(res.Ops) > 1 && res.Ops[1].Resop == nfs4.OP_CLOSE && f.c.minor == 0 {
		f.mu.Lock()
		if seqCounts(res.Ops[1].Opclose.Status) {
			f.seqid++
		}
		f.mu.Unlock()
	}
	if err := res.Err(); err != nil {
		if isStateError(f.c.statusError(err, "")) {
			return nil // already gone
		}
		return f.c.statusError(err, f.name)
	}
	return nil
}

// closeFiles closes every open file, best effort.
func (c *Client) closeFiles(ctx context.Context) {
	c.omu.Lock()
	c.opensClosed = true
	files := make([]*openFile, 0, len(c.opens))
	for f := range c.opens {
		files = append(files, f)
	}
	c.omu.Unlock()
	for _, f := range files {
		if err := f.Close(ctx); err != nil {
			c.cfg.Logger.Debug(ctx, "nfs: closing file", slog.String("name", f.name), slog.Any(logx.KeyErr, err))
		}
		if ctx.Err() != nil {
			return
		}
	}
}
