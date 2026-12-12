package v3

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

const (
	// version is the protocol version string this backend reports and
	// accepts.
	version = "3"

	// headroom is reserved from the RPC record limit for the headers
	// around bulk data.
	headroom = 4096

	// defaultMaxRead is used when the server reports neither rtmax nor
	// rtpref.
	defaultMaxRead = 64 << 10

	// maxReplyArray bounds the elements of any array in a decoded reply.
	maxReplyArray = 1024
)

// ErrUnsupportedAuth is wrapped when the MOUNT reply lists no authentication
// flavor this client can send.
var ErrUnsupportedAuth = errors.New("v3: server requires an unsupported authentication flavor")

// errClosed is returned for calls on a closed client.
var errClosed = fmt.Errorf("v3: client closed: %w", sunrpc.ErrClosed)

// Client is an NFSv3 [proto.Backend].
type Client struct {
	cfg proto.Config
	tp  *transport

	// mountPort is the port of the MOUNT service. Close sends UMNT there.
	mountPort uint16

	root proto.Entry

	// pseudo is the synthetic root that lists the server's exports, or nil
	// when cfg.Export was mounted directly. See pseudo.go.
	pseudo *pseudoTree

	// maxRead and maxDir are set once at Dial, and again each time a
	// pseudo export is mounted, so they are atomic.
	maxRead atomic.Uint32
	maxDir  atomic.Uint32 // largest READDIR or READDIRPLUS reply

	// noPlus is set when the server answered NFS3ERR_NOTSUPP to
	// READDIRPLUS. Listings use READDIR from then on.
	noPlus atomic.Bool

	closed    atomic.Bool
	closeOnce sync.Once
}

var _ proto.Backend = (*Client)(nil)

// Dial finds the MOUNT service, mounts cfg.Export and connects to NFS. vers
// must be "3".
//
// Dial wraps [proto.ErrVersionUnsupported] when the portmapper has no MOUNT
// version 3 registered, or when the MOUNT or NFS service does not speak
// version 3. A portmapper that cannot be reached is an ordinary error. An
// export that does not list AUTH_SYS (AUTH_NONE with cfg.Anonymous) gives an
// error wrapping [ErrUnsupportedAuth].
func Dial(ctx context.Context, cfg proto.Config, vers string) (proto.Backend, error) {
	if vers != version {
		return nil, fmt.Errorf("v3: unknown version %q", vers)
	}
	if !strings.HasPrefix(cfg.Export, "/") {
		return nil, fmt.Errorf("v3: export %q is not an absolute path", cfg.Export)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	port := cfg.MountPort
	if port == 0 {
		var err error
		if port, err = findMountPort(ctx, cfg); err != nil {
			return nil, err
		}
	}
	rootFH, err := mount(ctx, cfg, port, cfg.Export)
	var tree *pseudoTree
	if err != nil {
		if tree = pseudoRoot(ctx, cfg, port, err); tree == nil {
			return nil, err
		}
	}
	tp, err := newTransport(ctx, cfg)
	if err != nil {
		if tree == nil {
			umount(context.WithoutCancel(ctx), cfg, port, cfg.Export)
		}
		return nil, err
	}
	c := &Client{cfg: cfg, tp: tp, mountPort: port, pseudo: tree}
	if tree != nil {
		// Without a handle there is no FSINFO yet: use the defaults until
		// the first export is mounted.
		c.setLimits(0, 0)
		c.root = tree.root()
		return c, nil
	}
	if err := c.attach(ctx, rootFH); err != nil {
		// The context may be the reason for the failure; tear down on our own.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), max(cfg.CallTimeout, time.Second))
		defer cancel()
		_ = c.Close(cctx)
		return nil, err
	}
	return c, nil
}

// entryError marks NFS3ERR_PERM from a call on the export root as a refusal
// at the entry step (see [proto.StatusError]). It leaves NFS3ERR_ACCES
// alone: that is the status of a failed mode or ACL check, which is what an
// ordinary permission problem on the root looks like, so it would make the
// source-port hint wrong more often than right. MOUNT refusals are marked
// in [mountError], both PERM and ACCES, because there ACCES is also what a
// server answers when it rejects the client, and the port is one reason.
func entryError(err error) error {
	var se *proto.StatusError
	if errors.As(err, &se) && se.Status == proto.StatusPerm {
		se.Entry = true
	}
	return err
}

// attach reads the transfer sizes and the attributes of the export root.
func (c *Client) attach(ctx context.Context, rootFH []byte) error {
	var info *nfs3.FSINFO3resok
	err := c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		info, err = nfs3.Fsinfo(ctx, rpc, rootFH)
		return err
	})
	if err != nil {
		return entryError(c.opError("FSINFO", "", err))
	}
	c.setLimits(uint32(info.Rtmax), uint32(info.Rtpref))
	var fa *nfs3.Fattr3
	err = c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		fa, err = nfs3.Getattr(ctx, rpc, rootFH)
		return err
	})
	if err != nil {
		return entryError(c.opError("GETATTR", "", err))
	}
	attr := toAttr(fa)
	if attr.Type != proto.TypeDir {
		return fmt.Errorf("v3: export %q is not a directory: %w", c.cfg.Export, &proto.StatusError{
			Version: version, Op: "GETATTR", Status: proto.StatusNotDir, Text: "NFS3ERR_NOTDIR"})
	}
	c.root = proto.Entry{Handle: rootFH, Attr: attr}
	return nil
}

// setLimits derives the read size and the directory reply size from the
// server's FSINFO answer, the configured limits and the record size.
func (c *Client) setLimits(rtmax, rtpref uint32) {
	record := uint64(c.cfg.MaxRecordSize)
	if record == 0 {
		record = sunrpc.DefaultMaxRecordSize
	}
	budget := uint32(max(record, 2*headroom) - headroom) //nolint:gosec // record is a uint32 value
	c.maxDir.Store(budget)
	m := uint64(defaultMaxRead)
	switch {
	case rtmax > 0:
		m = uint64(rtmax)
	case rtpref > 0:
		m = uint64(rtpref)
	}
	m = min(m, uint64(budget))
	if c.cfg.MaxReadSize > 0 {
		m = min(m, uint64(c.cfg.MaxReadSize))
	}
	c.maxRead.Store(uint32(max(m, 1))) //nolint:gosec // m <= budget
}

// Version implements [proto.Backend].
func (c *Client) Version() string { return version }

// MaxRead implements [proto.Backend].
func (c *Client) MaxRead() uint32 { return c.maxRead.Load() }

// inFlight is how many READs one ReadAt may have outstanding.
func (c *Client) inFlight() int {
	if c.cfg.MaxInFlight > 0 {
		return c.cfg.MaxInFlight
	}
	return sunrpc.DefaultMaxInFlight
}

// Ping implements [proto.Backend]. It calls NFSPROC3_NULL through the same
// path as every other call: under the call timeout, replacing a broken
// connection first.
func (c *Client) Ping(ctx context.Context) error {
	if err := c.do(ctx, nfs3.Null); err != nil {
		return c.opError("NULL", "", err)
	}
	return nil
}

// Root implements [proto.Backend].
func (c *Client) Root(context.Context) (proto.Entry, error) { return c.root, nil }

// Close implements [proto.Backend]. It fails the calls in flight, closes the
// NFS connection and tells the MOUNT service with UMNT that the export, or
// each export the pseudo root mounted, is no longer in use. The UMNT is best
// effort: it runs on a new connection under the call timeout and ctx, and
// its failure is not reported. Close is safe to call more than once.
func (c *Client) Close(ctx context.Context) error {
	c.closeOnce.Do(func() {
		if ctx == nil {
			ctx = context.Background()
		}
		c.closed.Store(true)
		c.tp.close()
		if c.pseudo == nil {
			umount(ctx, c.cfg, c.mountPort, c.cfg.Export)
			return
		}
		for _, p := range c.pseudo.mounted() {
			umount(ctx, c.cfg, c.mountPort, p)
		}
	})
	return nil
}

// dialConn opens a connection to addr with the configured dialer and dial
// timeout.
func dialConn(ctx context.Context, cfg proto.Config, addr string) (net.Conn, error) {
	if cfg.DialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.DialTimeout)
		defer cancel()
	}
	dial := cfg.Dialer
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("v3: dial %s: %w", addr, err)
	}
	return conn, nil
}

// rpcConfig returns the RPC settings for a connection to program prog
// version vers. With none set the calls carry AUTH_NONE whatever the
// options say; the portmapper needs no identity.
func rpcConfig(cfg proto.Config, prog, vers uint32, none bool) (sunrpc.Config, error) {
	record := int(cfg.MaxRecordSize)
	if record == 0 {
		record = sunrpc.DefaultMaxRecordSize
	}
	rc := sunrpc.Config{
		Prog:          prog,
		Vers:          vers,
		Cred:          sunrpc.AuthNone(),
		MaxInFlight:   cfg.MaxInFlight,
		MaxRecordSize: cfg.MaxRecordSize,
		Logger:        cfg.Logger,
		Limits:        xdr.Limits{MaxOpaque: record, MaxArray: maxReplyArray},
	}
	if cfg.Anonymous || none {
		return rc, nil
	}
	machine, err := os.Hostname()
	if err != nil || machine == "" {
		machine = "localhost"
	}
	if len(machine) > 255 {
		machine = machine[:255]
	}
	rc.Cred, err = sunrpc.AuthSys(uint32(time.Now().Unix()), machine, cfg.UID, cfg.GID, cfg.GIDs) //nolint:gosec // stamp wraps by design
	if err != nil {
		return rc, fmt.Errorf("v3: credentials: %w", err)
	}
	return rc, nil
}
