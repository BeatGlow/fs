package sunrpc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/xdr"
)

// Defaults applied to zero [Config] fields.
const (
	DefaultMaxInFlight    = 64
	DefaultMaxRecordSize  = 1<<20 + 64<<10
	DefaultMaxFragment    = 1 << 20
	readBufferSize        = 32 << 10
	initialRequestBufSize = 512

	// aliasMinOpaque is the size from which a decoded opaque shares the reply
	// record instead of copying out of it. Below it the copy is cheap and a
	// small value must not pin a record of up to MaxRecordSize bytes.
	aliasMinOpaque = 4 << 10

	// maxPooledRequest is the largest request buffer kept for reuse.
	maxPooledRequest = 64 << 10
)

// encoderPool holds encoders with a request buffer, to spare an encoder and
// a 512-byte allocation per call.
var encoderPool = sync.Pool{
	New: func() any { return xdr.NewEncoder(make([]byte, 0, initialRequestBufSize)) },
}

// releaseEncoder returns e to the pool unless its buffer grew large. The
// caller must be done with e.Bytes().
func releaseEncoder(e *xdr.Encoder) {
	if cap(e.Bytes()) <= maxPooledRequest {
		encoderPool.Put(e)
	}
}

// Config configures a [Client]. Prog, Vers and [Cred] are sent in every call.
type Config struct {
	Prog, Vers uint32
	Cred       Cred // the zero value is sent as AUTH_NONE

	// MaxInFlight bounds concurrent calls; [Client.Call] blocks when the
	// limit is reached. Zero means [DefaultMaxInFlight].
	MaxInFlight int

	// MaxRecordSize bounds a reassembled reply record. A larger reply makes
	// the client fail with [ErrRecordTooLarge]. Zero means
	// [DefaultMaxRecordSize].
	MaxRecordSize uint32

	// MaxFragmentSize is the largest fragment the client writes; longer
	// requests are split. Zero means [DefaultMaxFragment]. Values above
	// 2^31-1 are clamped.
	MaxFragmentSize uint32

	// Limits bound the decoding of procedure results. Zero fields use the
	// [xdr.DefaultLimits].
	Limits xdr.Limits

	// Logger receives debug messages about dropped replies and the cause of
	// client failure. The nil Logger logs nothing.
	Logger logx.Logger
}

// result is what the reader goroutine delivers to a waiting call.
type result struct {
	results []byte
	err     error
}

// Client is an ONC RPC client bound to one connection. See the package
// documentation for the concurrency and failure model.
type Client struct {
	conn net.Conn
	cfg  Config
	log  logx.Logger

	slots    chan struct{} // MaxInFlight semaphore
	writeSem chan struct{} // capacity 1: serializes record writes, ctx-aware
	nextXID  atomic.Uint32

	mu      sync.Mutex
	pending map[uint32]chan result
	err     error // set once, under mu, before done is closed

	done       chan struct{}
	readerDone chan struct{}
}

// NewClient returns a [Client] that speaks RPC program cfg.Prog version
// cfg.Vers over conn and starts its reader goroutine. The client owns conn.
func NewClient(conn net.Conn, cfg Config) *Client {
	if cfg.MaxInFlight <= 0 {
		cfg.MaxInFlight = DefaultMaxInFlight
	}
	if cfg.MaxRecordSize == 0 {
		cfg.MaxRecordSize = DefaultMaxRecordSize
	}
	if cfg.MaxFragmentSize == 0 {
		cfg.MaxFragmentSize = DefaultMaxFragment
	}
	cfg.MaxFragmentSize = min(cfg.MaxFragmentSize, maxFragmentBits)
	c := &Client{
		conn:       conn,
		cfg:        cfg,
		log:        cfg.Logger,
		slots:      make(chan struct{}, cfg.MaxInFlight),
		writeSem:   make(chan struct{}, 1),
		pending:    make(map[uint32]chan result),
		done:       make(chan struct{}),
		readerDone: make(chan struct{}),
	}
	// XIDs only need to be distinct among calls in flight; a random start
	// avoids replays being confused after a reconnect.
	c.nextXID.Store(rand.Uint32()) //nolint:gosec // not a security boundary
	go c.readLoop()
	return c
}

// Done returns a channel that is closed when the client is unusable, either
// because the connection failed or because of [Client.Close].
func (c *Client) Done() <-chan struct{} { return c.done }

// Err returns why the client is unusable, or nil while it is usable. After
// [Client.Close] it is [ErrClosed]; otherwise it wraps the connection,
// framing or header error that killed the client.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close closes the connection, fails pending calls with [ErrClosed], and
// waits for the reader goroutine to exit. It is safe to call more than once
// and from several goroutines; it always returns nil.
func (c *Client) Close() error {
	c.fail(ErrClosed)
	<-c.readerDone
	return nil
}

// fail marks the client dead with cause, closes the connection and wakes all
// waiters. Only the first cause is kept.
func (c *Client) fail(cause error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = cause
	clear(c.pending)
	close(c.done)
	c.mu.Unlock()
	if !errors.Is(cause, ErrClosed) {
		c.log.Debug(context.Background(), "sunrpc: client failed", slog.Any(logx.KeyErr, cause))
	}
	// The close error carries no information the caller can act on.
	_ = c.conn.Close()
}

// dead returns the failure to report for a call on a dead client.
func (c *Client) dead() error {
	return fmt.Errorf("sunrpc: connection unusable: %w", c.Err())
}

// readLoop reads reply records and routes them to waiting calls until the
// connection fails.
func (c *Client) readLoop() {
	defer close(c.readerDone)
	r := bufio.NewReaderSize(c.conn, readBufferSize)
	for {
		rec, err := readRecord(r, c.cfg.MaxRecordSize)
		if err != nil {
			c.fail(fmt.Errorf("sunrpc: read: %w", err))
			return
		}
		xid, err := peekXID(rec)
		if err != nil {
			c.fail(err)
			return
		}
		ch := c.take(xid)
		if ch == nil {
			if c.log.Enabled(context.Background(), slog.LevelDebug) {
				c.log.Debug(context.Background(), "sunrpc: dropping reply for unknown xid", slog.Uint64("xid", uint64(xid)))
			}
			continue
		}
		h, err := decodeReply(rec)
		if err != nil {
			c.fail(err)
			return
		}
		ch <- result{results: h.results, err: h.err} // buffered, never blocks
	}
}

// take removes and returns the pending channel for xid, or nil.
func (c *Client) take(xid uint32) chan result {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := c.pending[xid]
	delete(c.pending, xid)
	return ch
}

// acquire takes a token from sem, or fails when ctx ends or the client dies.
func (c *Client) acquire(ctx context.Context, sem chan struct{}) error {
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.dead()
	}
}

// Call invokes procedure proc, encoding args and decoding the results into
// res. A nil args sends no arguments and a nil res expects an empty result
// (void); a non-void result must be consumed completely.
//
// Call blocks while [Config.MaxInFlight] calls are outstanding, and waits for
// the reply, ctx or the client's death, whichever comes first. If ctx ends
// first, Call returns ctx.Err() and the late reply is dropped; the client
// stays usable. If ctx ends while the request is being written, the record
// may be half sent, so Call returns an error wrapping ctx.Err() and the
// client is dead from then on, as it is after any write error.
//
// Errors: [*AcceptError] and [*RejectError] describe a call the server did
// not execute. [ErrTrailingData] or an xdr error means the results did not
// match res. If the client is dead the error wraps the cause from
// [Client.Err], so [errors.Is](err, [ErrClosed]) detects [Client.Close].
func (c *Client) Call(ctx context.Context, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	select {
	case <-c.done:
		return c.dead()
	default:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.acquire(ctx, c.slots); err != nil {
		return err
	}
	defer func() { <-c.slots }()

	xid := c.nextXID.Add(1)
	enc, err := c.encodeCall(xid, proc, args)
	if err != nil {
		return err
	}

	ch := make(chan result, 1)
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		releaseEncoder(enc)
		return c.dead()
	}
	c.pending[xid] = ch
	c.mu.Unlock()
	defer c.forget(xid)

	err = c.send(ctx, enc.Bytes())
	releaseEncoder(enc) // the write has returned; nothing reads the buffer now
	if err != nil {
		return err
	}

	select {
	case r := <-ch:
		return decodeResults(r, res, c.cfg.Limits)
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		select { // a reply delivered just before death still counts
		case r := <-ch:
			return decodeResults(r, res, c.cfg.Limits)
		default:
		}
		return c.dead()
	}
}

// forget deregisters xid so that a late reply is dropped.
func (c *Client) forget(xid uint32) {
	c.mu.Lock()
	delete(c.pending, xid)
	c.mu.Unlock()
}

// encodeCall returns an encoder holding the call message for one request,
// preceded by recordHeaderLen bytes for the record header (see writeFramed).
// The caller releases it with releaseEncoder.
func (c *Client) encodeCall(xid, proc uint32, args xdr.Marshaler) (*xdr.Encoder, error) {
	e := encoderPool.Get().(*xdr.Encoder) //nolint:forcetypeassert // New only makes encoders
	e.Reset()
	e.Uint32(0) // record header, filled in by writeFramed
	if err := encodeCallHeader(e, xid, c.cfg.Prog, c.cfg.Vers, proc, c.cfg.Cred); err != nil {
		releaseEncoder(e)
		return nil, err
	}
	if args != nil {
		if err := args.MarshalXDR(e); err != nil {
			releaseEncoder(e)
			return nil, fmt.Errorf("sunrpc: encode args: %w", err)
		}
	}
	return e, nil
}

// send writes one record; rec starts with the reserved header bytes of
// writeFramed. ctx interrupts a blocked write by moving the write
// deadline to now. A failed or interrupted write may leave a partial record
// on the wire, so any write error kills the client.
func (c *Client) send(ctx context.Context, rec []byte) error {
	if err := c.acquire(ctx, c.writeSem); err != nil {
		return err
	}
	defer func() { <-c.writeSem }()
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(fired)
		_ = c.conn.SetWriteDeadline(time.Now()) // an error means the conn is closed already
	})
	err := writeFramed(c.conn, rec, int(c.cfg.MaxFragmentSize))
	if !stop() {
		<-fired // the deadline is set; never leave it behind for the next write
		if err == nil {
			_ = c.conn.SetWriteDeadline(time.Time{})
		}
	}
	if err == nil {
		return nil
	}
	c.fail(fmt.Errorf("sunrpc: write: %w", err))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("sunrpc: write interrupted: %w", ctxErr)
	}
	return c.dead()
}

func decodeResults(r result, res xdr.Unmarshaler, limits xdr.Limits) error {
	if r.err != nil {
		return r.err
	}
	d := xdr.NewDecoder(r.results, limits)
	// The record was allocated for this reply alone and nothing else touches
	// it, so large opaques (READ data) can alias it instead of being copied.
	d.AliasOpaque(aliasMinOpaque)
	if res != nil {
		if err := res.UnmarshalXDR(d); err != nil {
			return fmt.Errorf("sunrpc: decode results: %w", err)
		}
	}
	if n := d.Remaining(); n > 0 {
		return fmt.Errorf("%w: %d bytes", ErrTrailingData, n)
	}
	return nil
}
