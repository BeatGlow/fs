package v4

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

const (
	// headroom is reserved from the RPC record limit for headers around
	// bulk data.
	headroom = 4096

	// defaultMaxRead is used when the server does not report maxread.
	defaultMaxRead = 64 << 10

	// lookupChunk bounds the names resolved by one COMPOUND.
	lookupChunk = 16
)

// entryAttrs is requested for every resolved object.
var entryAttrs = nfs4.MustRequest(
	nfs4.FATTR4_TYPE, nfs4.FATTR4_CHANGE, nfs4.FATTR4_SIZE, nfs4.FATTR4_FSID,
	nfs4.FATTR4_FILEID, nfs4.FATTR4_MODE, nfs4.FATTR4_NUMLINKS, nfs4.FATTR4_OWNER,
	nfs4.FATTR4_OWNER_GROUP, nfs4.FATTR4_TIME_ACCESS, nfs4.FATTR4_TIME_METADATA,
	nfs4.FATTR4_TIME_MODIFY,
)

// dirAttrs is requested for directory entries: the entry attributes plus the
// handle and the per-entry error.
var dirAttrs = nfs4.MustRequest(
	nfs4.FATTR4_TYPE, nfs4.FATTR4_CHANGE, nfs4.FATTR4_SIZE, nfs4.FATTR4_FSID,
	nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_FILEID,
	nfs4.FATTR4_MODE, nfs4.FATTR4_NUMLINKS, nfs4.FATTR4_OWNER,
	nfs4.FATTR4_OWNER_GROUP, nfs4.FATTR4_TIME_ACCESS, nfs4.FATTR4_TIME_METADATA,
	nfs4.FATTR4_TIME_MODIFY,
)

// rootAttrs is requested once for the export root.
var rootAttrs = nfs4.MustRequest(
	nfs4.FATTR4_TYPE, nfs4.FATTR4_CHANGE, nfs4.FATTR4_SIZE, nfs4.FATTR4_FSID,
	nfs4.FATTR4_LEASE_TIME, nfs4.FATTR4_FILEID, nfs4.FATTR4_MAXREAD, nfs4.FATTR4_MODE,
	nfs4.FATTR4_NUMLINKS, nfs4.FATTR4_OWNER, nfs4.FATTR4_OWNER_GROUP,
	nfs4.FATTR4_TIME_ACCESS, nfs4.FATTR4_TIME_METADATA, nfs4.FATTR4_TIME_MODIFY,
)

// Client is an NFSv4 [proto.Backend].
type Client struct {
	cfg     proto.Config
	version string
	minor   uint32
	tp      *transport
	sess    *session.Session // nil for 4.0

	root       proto.Entry
	maxRead    uint32
	maxDir     uint32 // largest READDIR reply
	chunk      int    // names per LOOKUP compound
	lease      time.Duration
	noReadPlus atomic.Bool // the server answered NFS4ERR_NOTSUPP to READ_PLUS

	closed    atomic.Bool
	closeOnce sync.Once
	lastUse   atomic.Int64 // unix nanoseconds of the last request
	epoch     atomic.Uint64
	ownerBase string
	ownerSeq  atomic.Uint64
	names     nameCache

	cmu sync.Mutex    // serializes replacing the 4.0 client ID
	cid atomic.Uint64 // 4.0 client ID

	omu   sync.Mutex
	opens map[*openFile]struct{}

	// opensClosed is set, under omu, when [Client.Close] takes its snapshot of
	// opens. A later [Client.Open] must not register a file that nothing would
	// close.
	opensClosed bool

	bg     sync.WaitGroup // 4.0 renewal goroutine
	bgStop context.CancelFunc
}

var _ proto.Backend = (*Client)(nil)

// Dial connects to cfg.Addr, mounts cfg.Export and returns a backend for the
// given minor version ("4.0", "4.1" or "4.2").
//
// Dial wraps [proto.ErrVersionUnsupported] when the server does not offer
// the version.
func Dial(ctx context.Context, cfg proto.Config, version string) (proto.Backend, error) {
	var minor uint32
	switch version {
	case "4.0":
	case "4.1":
		minor = 1
	case "4.2":
		minor = 2
	default:
		return nil, fmt.Errorf("v4: unknown version %q", version)
	}
	if !strings.HasPrefix(cfg.Export, "/") {
		return nil, fmt.Errorf("v4: export %q is not an absolute path", cfg.Export)
	}
	tp, err := newTransport(ctx, cfg)
	if err != nil {
		return nil, err
	}
	owner, err := newOwnerBase()
	if err != nil {
		tp.close()
		return nil, err
	}
	c := &Client{cfg: cfg, version: version, minor: minor, chunk: lookupChunk, tp: tp, ownerBase: owner}
	c.touch()
	if err := c.mount(ctx); err != nil {
		// The context may be the reason for the failure; tear down on our own.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), max(cfg.CallTimeout, time.Second))
		defer cancel()
		_ = c.Close(cctx)
		return nil, err
	}
	return c, nil
}

func dialConn(ctx context.Context, cfg proto.Config) (net.Conn, error) {
	if cfg.DialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.DialTimeout)
		defer cancel()
	}
	dial := cfg.Dialer
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("v4: dial %s: %w", cfg.Addr, err)
	}
	return conn, nil
}

// maxReplyArray bounds the elements of any array in a decoded reply.
const maxReplyArray = 1024

func rpcConfig(cfg proto.Config) (sunrpc.Config, error) {
	rc := sunrpc.Config{
		Prog:          nfs4.NFS4_PROGRAM,
		Vers:          nfs4.NFS_V4,
		Cred:          sunrpc.AuthNone(),
		MaxInFlight:   cfg.MaxInFlight,
		MaxRecordSize: cfg.MaxRecordSize,
		Logger:        cfg.Logger,
		// No reply array this client requests is longer than a few dozen
		// entries (a COMPOUND of lookupChunk names has 3*lookupChunk+1
		// results); the xdr default of 65536 would let a server make each
		// decoded array cost megabytes.
		Limits: xdr.Limits{MaxArray: maxReplyArray},
	}
	if !cfg.Anonymous {
		machine, err := os.Hostname()
		if err != nil || machine == "" {
			machine = "localhost"
		}
		if len(machine) > 255 {
			machine = machine[:255]
		}
		rc.Cred, err = sunrpc.AuthSys(uint32(time.Now().Unix()), machine, cfg.UID, cfg.GID, cfg.GIDs) //nolint:gosec // stamp wraps by design
		if err != nil {
			return rc, fmt.Errorf("v4: credentials: %w", err)
		}
	}
	return rc, nil
}

// mount pings the server, walks to the export and reads its limits.
func (c *Client) mount(ctx context.Context) error {
	err := c.withTimeout(ctx, func(ctx context.Context) error {
		return c.tp.null(ctx)
	})
	if err != nil {
		return c.rpcError("NULL", err)
	}
	if c.minor > 0 {
		if err := c.startSession(ctx); err != nil {
			return err
		}
	}
	cp := new(nfs4.Compound).PutRootFH()
	var names []string
	for _, n := range strings.Split(c.cfg.Export, "/") {
		if n != "" {
			names = append(names, n)
			cp.Lookup(n)
		}
	}
	fhIdx := cp.Len()
	cp.GetFH().GetAttr(rootAttrs)
	res, err := c.do(ctx, cp)
	if err != nil {
		return err
	}
	if err := res.Err(); err != nil {
		name := ""
		var oe *nfs4.OpError
		if errors.As(err, &oe) && oe.Index >= 1 && oe.Index <= len(names) {
			name = names[oe.Index-1]
		}
		if oe != nil && oe.Status == nfs4.NFS4ERR_WRONGSEC {
			return c.wrongSec(ctx, names, oe.Index)
		}
		serr := c.statusError(err, name)
		// Index 0 is PUTROOTFH and the LOOKUPs follow it. A permission
		// refusal on one of them is the step into the export.
		var se *proto.StatusError
		if errors.As(serr, &se) && oe != nil && oe.Index >= 1 && oe.Index <= len(names) && se.Status == proto.StatusPerm {
			se.Entry = true
		}
		return serr
	}
	fh, err := res.GetFH(fhIdx)
	if err != nil {
		return c.statusError(err, "")
	}
	raw, err := res.GetAttr(fhIdx + 1)
	if err != nil {
		return c.statusError(err, "")
	}
	a, err := nfs4.DecodeAttrs(raw)
	if err != nil {
		return err
	}
	attr := toAttr(a)
	if attr.Type != proto.TypeDir {
		return fmt.Errorf("v4: export %q is not a directory: %w", c.cfg.Export, &proto.StatusError{
			Version: c.version, Op: "LOOKUP", Status: proto.StatusNotDir, Text: "NFS4ERR_NOTDIR"})
	}
	c.root = proto.Entry{Handle: fh, Attr: attr}
	c.lease = time.Duration(a.LeaseTime) * time.Second
	c.setLimits(a.MaxRead)
	if c.sess != nil {
		c.sess.SetLease(c.lease)
	}
	if c.minor == 0 {
		if err := c.establish40(ctx); err != nil {
			return err
		}
		if c.lease > 0 {
			var bctx context.Context
			bctx, c.bgStop = context.WithCancel(context.Background())
			c.bg.Add(1)
			go c.renewLoop(bctx, max(c.lease/3, minRenewInterval))
		}
	}
	return nil
}

func (c *Client) setLimits(serverMax uint64) {
	record := uint64(c.cfg.MaxRecordSize)
	if record == 0 {
		record = sunrpc.DefaultMaxRecordSize
	}
	if c.sess != nil {
		record = min(record, uint64(c.sess.MaxResponseSize()))
	}
	budget := uint32(max(record, 2*headroom) - headroom) //nolint:gosec // record is a uint32 value
	c.maxDir = budget
	m := uint64(defaultMaxRead)
	if serverMax > 0 {
		m = serverMax
	}
	m = min(m, uint64(budget))
	if c.cfg.MaxReadSize > 0 {
		m = min(m, uint64(c.cfg.MaxReadSize))
	}
	c.maxRead = uint32(max(m, 1)) //nolint:gosec // m <= budget
}

// inFlight is the number of READs one ReadAt keeps outstanding.
func (c *Client) inFlight() int {
	if c.cfg.MaxInFlight > 0 {
		return c.cfg.MaxInFlight
	}
	return sunrpc.DefaultMaxInFlight
}

// Version implements [proto.Backend].
func (c *Client) Version() string { return c.version }

// MaxRead implements [proto.Backend].
func (c *Client) MaxRead() uint32 { return c.maxRead }

// Lease returns the server's lease time.
func (c *Client) Lease() time.Duration { return c.lease }

// Ping implements [proto.Backend]. It calls NFSPROC4_NULL on the current
// connection under the call timeout. When the connection is lost it replaces
// it, as any other call does. On 4.1 and later the replacement goes through
// the session, which binds the new connection to it; a NULL sent on a
// connection that the session did not bind would leave the next request to
// fail with NFS4ERR_CONN_NOT_BOUND_TO_SESSION and replace the session, so
// there the repeat is a SEQUENCE-only compound.
func (c *Client) Ping(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.closed.Load() {
		return errClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.touch()
	err := c.withTimeout(ctx, c.tp.null)
	if err == nil {
		return nil
	}
	if c.closed.Load() {
		return errClosed
	}
	if !errors.Is(err, session.ErrConnLost) || ctx.Err() != nil {
		return c.rpcError("NULL", err)
	}
	if c.sess != nil {
		res, derr := c.do(ctx, new(nfs4.Compound))
		if derr != nil {
			return derr
		}
		if serr := res.Err(); serr != nil {
			return c.statusError(serr, "")
		}
		return nil
	}
	for range maxReconnects {
		if rerr := c.tp.reconnect(ctx); rerr != nil {
			return c.rpcError("NULL", rerr)
		}
		if err = c.withTimeout(ctx, c.tp.null); err == nil {
			return nil
		}
		if !errors.Is(err, session.ErrConnLost) || ctx.Err() != nil {
			break
		}
	}
	return c.rpcError("NULL", err)
}

// Root implements [proto.Backend].
func (c *Client) Root(context.Context) (proto.Entry, error) { return c.root, nil }

// Close implements [proto.Backend]. It stops lease renewal, closes the open
// files, and on 4.1 and 4.2 destroys the session and client ID, all within
// ctx and the call timeout. It then closes the connection and is safe to
// call more than once. Failures to tell the server are not reported: the
// connection is gone either way.
func (c *Client) Close(ctx context.Context) error {
	c.closeOnce.Do(func() {
		if c.bgStop != nil {
			c.bgStop()
			c.bg.Wait()
		}
		if c.cfg.CallTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 4*c.cfg.CallTimeout)
			defer cancel()
		}
		c.closeFiles(ctx)
		c.closed.Store(true)
		if c.sess != nil {
			if err := c.sess.Close(ctx); err != nil {
				c.cfg.Logger.Debug(ctx, "nfs: closing session", slog.Any(logx.KeyErr, err))
			}
		}
		c.tp.close()
	})
	return nil
}
