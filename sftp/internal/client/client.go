package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// Defaults for [Config].
const (
	DefaultMaxInFlight = 32

	// DefaultMaxDirEntries is [defaults.MaxEntries].
	DefaultMaxDirEntries = defaults.MaxEntries

	// DefaultMaxDirBytes bounds the names one listing keeps.
	DefaultMaxDirBytes = 32 << 20

	// DefaultReadSize is the chunk size when the server announces no limits.
	DefaultReadSize = 32768

	// dataOverhead is the bytes of a DATA frame besides the data: type,
	// request ID and string length.
	dataOverhead = 9

	// maxEmpty is how many empty replies in a row count as no progress.
	maxEmpty = 3

	// writeStallGrace is how long a write may keep going after its ctx
	// ended before the client gives up the connection. A write that is
	// merely slow gets to finish, so a caller that cancels a sibling request
	// does not cost everyone the connection.
	writeStallGrace = 2 * time.Second

	// minServerRead is the smallest read cap taken from the server's
	// limits; a smaller advertised value would make reads crawl and is
	// ignored.
	minServerRead = 4096

	// closeTimeout bounds the CLOSE sent when a ctx has already ended.
	closeTimeout = 5 * time.Second
)

// Config configures a [Client]. The zero value selects the defaults.
type Config struct {
	// Logger receives Debug records. The zero Logger is disabled.
	Logger logx.Logger

	// MaxInFlight bounds outstanding requests, abandoned ones included.
	// Default [DefaultMaxInFlight].
	MaxInFlight int

	// MaxReadSize caps the bytes asked for in one READ. The server's
	// limits@openssh.com value lowers it further, unless that value is under
	// 4 KiB, which is ignored. Without that extension it is at most [DefaultReadSize]. Default [wire.DefaultMaxRead].
	MaxReadSize int

	// MaxPacket rejects any incoming frame longer than this many bytes
	// before reading its body. Default MaxReadSize plus [wire.PacketSlack].
	MaxPacket uint32

	// MaxNames bounds the entries in one NAME reply. Default
	// [wire.DefaultMaxNames].
	MaxNames uint32

	// MaxDirEntries bounds the entries returned by one ReadDir. Default
	// [DefaultMaxDirEntries].
	MaxDirEntries int

	// MaxDirBytes bounds the total bytes of the names one ReadDir keeps;
	// a listing over it gives [ErrTooManyEntries]. Each entry also counts
	// a fixed overhead for its attributes. Default [DefaultMaxDirBytes].
	MaxDirBytes int
}

func (c Config) resolved() Config {
	if c.MaxInFlight <= 0 {
		c.MaxInFlight = DefaultMaxInFlight
	}
	if c.MaxReadSize <= 0 {
		c.MaxReadSize = wire.DefaultMaxRead
	}
	if c.MaxPacket == 0 {
		c.MaxPacket = uint32(min(c.MaxReadSize, 1<<30)) + wire.PacketSlack //nolint:gosec // clamped
	}
	if c.MaxNames == 0 {
		c.MaxNames = wire.DefaultMaxNames
	}
	if c.MaxDirEntries <= 0 {
		c.MaxDirEntries = DefaultMaxDirEntries
	}
	if c.MaxDirBytes <= 0 {
		c.MaxDirBytes = DefaultMaxDirBytes
	}
	return c
}

// Info is what [Client.Init] learned about the server.
type Info struct {
	// Version is the protocol version the server answered with (always 3).
	Version uint32

	// Extensions maps the extension names the server announced to their
	// data.
	Extensions map[string]string

	// Limits is the limits@openssh.com reply, nil if the server does not
	// offer it.
	Limits *wire.ServerLimits

	// MaxRead is the largest READ the client sends.
	MaxRead int

	// MaxOpenHandles is the server's handle limit, 0 if it states none.
	MaxOpenHandles int
}

// Handle identifies an open file or directory on the server.
type Handle string

// DirEntry is one entry of a directory listing.
type DirEntry struct {
	Name string

	// Attrs holds the entry's attributes without their Extended pairs.
	Attrs wire.Attrs
}

type call struct {
	ch        chan reply
	abandoned bool
	detached  bool // sent by sendDetached: nobody ever waits for the reply
}

type reply struct {
	msg wire.Message
	err error
}

// Client multiplexes SFTP requests over one connection.
type Client struct {
	cfg  Config
	lim  wire.Limits
	log  logx.Logger
	rwc  io.ReadWriteCloser
	slot chan struct{} // in-flight slots
	wsem chan struct{} // write lock, ctx-aware

	mu      sync.Mutex
	pending map[uint32]*call
	nextID  uint32
	err     error

	maxRead atomic.Int64
	done    chan struct{}
	exited  chan struct{} // closed when the reader goroutine returns
	once    sync.Once
}

// New returns a [Client] on rwc and starts its reader goroutine. The caller
// must call [Client.Init] before any other operation and [Client.Close] when
// done.
func New(rwc io.ReadWriteCloser, cfg Config) *Client {
	cfg = cfg.resolved()
	c := &Client{
		cfg:     cfg,
		lim:     wire.Limits{MaxPacket: cfg.MaxPacket, MaxNames: cfg.MaxNames}.Resolved(),
		log:     cfg.Logger,
		rwc:     rwc,
		slot:    make(chan struct{}, cfg.MaxInFlight),
		wsem:    make(chan struct{}, 1),
		pending: make(map[uint32]*call),
		done:    make(chan struct{}),
		exited:  make(chan struct{}),
	}
	c.maxRead.Store(int64(min(cfg.MaxReadSize, DefaultReadSize)))
	go c.readLoop()
	return c
}

// Done returns a channel that is closed when the client has failed or been
// closed.
func (c *Client) Done() <-chan struct{} { return c.done }

// Err returns the cause once [Client.Done] is closed, nil before.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close closes the connection, fails pending calls with [ErrClosed] and waits
// for the reader goroutine. It is safe to call more than once and returns the
// connection's close error the first time.
func (c *Client) Close() error {
	err := c.fail(ErrClosed)
	<-c.exited
	return err
}

// MaxRead returns the largest READ the client sends, as set by [Client.Init].
func (c *Client) MaxRead() int { return int(c.maxRead.Load()) }

// fail records cause, closes the connection and wakes every waiter. Only the
// first call has an effect; it returns the connection's close error.
//
// done is closed together with setting err, under mu: send returns err as soon
// as it is set, and a caller that gets it must already see the client dead in
// [Client.Done], or it takes a lost connection for an ordinary error and does
// not retry. Closing the connection can take a while, so it comes after.
func (c *Client) fail(cause error) (closeErr error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = cause
		close(c.done)
		pend := c.pending
		c.pending = make(map[uint32]*call)
		c.mu.Unlock()
		closeErr = c.rwc.Close()
		for _, cl := range pend {
			if !cl.abandoned {
				cl.ch <- reply{err: cause}
			}
		}
		c.log.Debug(context.Background(), "sftp client down", slog.Any(logx.KeyErr, cause))
	})
	return closeErr
}

func (c *Client) readLoop() {
	defer close(c.exited)
	for {
		typ, payload, err := wire.ReadFrame(c.rwc, c.cfg.MaxPacket)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			_ = c.fail(fmt.Errorf("sftp client: read: %w", err))
			return
		}
		msg, err := wire.Unmarshal(typ, payload, c.lim)
		if err != nil {
			_ = c.fail(fmt.Errorf("%w: %w", ErrProtocol, err))
			return
		}
		var id uint32
		switch m := msg.(type) {
		case *wire.VersionReply:
			id = 0
		case wire.IDer:
			id = m.RequestID()
		default:
			_ = c.fail(fmt.Errorf("%w: unexpected %v from server", ErrProtocol, typ))
			return
		}
		if !c.deliver(id, msg) {
			_ = c.fail(fmt.Errorf("%w: %v for unknown request %d", ErrProtocol, typ, id))
			return
		}
	}
}

// deliver hands msg to the call waiting on id. It reports false if nobody
// (not even an abandoned call) waits for id.
func (c *Client) deliver(id uint32, msg wire.Message) bool {
	c.mu.Lock()
	cl, ok := c.pending[id]
	if ok {
		delete(c.pending, id)
	}
	c.mu.Unlock()
	if !ok {
		return false
	}
	if cl.abandoned {
		switch {
		case !cl.detached:
			c.log.Debug(context.Background(), "sftp late reply dropped", slog.Uint64("id", uint64(id)), slog.String("type", msg.Type().String()))
		case !isOK(msg):
			c.log.Debug(context.Background(), "sftp detached request failed", slog.Uint64("id", uint64(id)), slog.String("type", msg.Type().String()))
		}
		<-c.slot
		return true
	}
	cl.ch <- reply{msg: msg}
	return true
}

func (c *Client) deadErr() error {
	select {
	case <-c.done:
		return c.Err()
	default:
		return nil
	}
}

// isOK reports whether msg is a STATUS reply with code OK.
func isOK(msg wire.Message) bool {
	st, ok := msg.(*wire.StatusReply)
	return ok && st.Code == wire.StatusOK
}

// roundTrip sends req and waits for its reply. A nil error means msg is the
// server's reply, which may be a STATUS; typed callers interpret it.
func (c *Client) roundTrip(ctx context.Context, req wire.Message) (wire.Message, error) {
	id, cl, err := c.send(ctx, req, false)
	if err != nil {
		return nil, err
	}
	select {
	case r := <-cl.ch:
		<-c.slot
		return r.msg, r.err
	case <-ctx.Done():
		c.abandon(id, cl)
		return nil, ctx.Err()
	}
}

// sendDetached writes req and returns without waiting for the reply. The
// request holds an in-flight slot until its reply arrives, so MaxInFlight
// also bounds detached requests; the reader frees the slot and logs a reply
// that is not STATUS OK. The error covers only getting the request out.
func (c *Client) sendDetached(ctx context.Context, req wire.Message) error {
	_, _, err := c.send(ctx, req, true)
	return err
}

// send takes an in-flight slot, registers req under a fresh request ID and
// writes it. On success the caller owns the slot until the reply arrives,
// except for a detached request, whose slot the reader frees.
func (c *Client) send(ctx context.Context, req wire.Message, detached bool) (uint32, *call, error) {
	if err := c.deadErr(); err != nil {
		return 0, nil, err
	}
	// A select with a free slot and a done ctx picks either at random, so
	// a request could go out under a context that had already ended.
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	select {
	case c.slot <- struct{}{}:
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case <-c.done:
		return 0, nil, c.Err()
	}

	var id uint32
	if idr, ok := req.(wire.IDer); ok {
		c.mu.Lock()
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			<-c.slot
			return 0, nil, err
		}
		for {
			c.nextID++
			if _, used := c.pending[c.nextID]; c.nextID != 0 && !used {
				break
			}
		}
		id = c.nextID
		idr.SetRequestID(id)
		c.mu.Unlock()
	}
	frame, err := wire.Marshal(nil, req, c.cfg.MaxPacket)
	if err != nil {
		<-c.slot
		return 0, nil, err
	}
	cl := &call{ch: make(chan reply, 1), abandoned: detached, detached: detached}
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		<-c.slot
		return 0, nil, err
	}
	c.pending[id] = cl
	c.mu.Unlock()

	if err := c.write(ctx, frame); err != nil {
		// Nothing, or a client-killing partial frame, went out. The slot is
		// freed exactly once: here if we still own the pending entry, or if
		// the call is not detached (a premature reply was only queued on
		// cl.ch and nobody frees it). A detached call that deliver already
		// took had its slot freed there.
		c.mu.Lock()
		own := c.pending[id] == cl
		if own {
			delete(c.pending, id)
		}
		c.mu.Unlock()
		if own || !detached {
			<-c.slot
		}
		return 0, nil, err
	}
	return id, cl, nil
}

// write sends one frame. A failed write kills the client, since part of the
// frame may have gone out. A ctx that ends while waiting for the write lock
// does not.
func (c *Client) write(ctx context.Context, frame []byte) error {
	select {
	case c.wsem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.Err()
	}
	defer func() { <-c.wsem }()
	if err := c.deadErr(); err != nil {
		return err
	}
	// The select above picks at random between a free lock and a done ctx;
	// nothing has gone out yet, so a done ctx stops here.
	if err := ctx.Err(); err != nil {
		return err
	}
	// A write blocks while the peer's window is closed. Once ctx has ended
	// and the write is still stuck after writeStallGrace, part of the frame
	// may be out, so the client dies; closing the connection unblocks the
	// Write. finished keeps both callbacks from acting once Write returned.
	var (
		tmu      sync.Mutex
		timer    *time.Timer
		finished bool
	)
	stop := context.AfterFunc(ctx, func() {
		tmu.Lock()
		defer tmu.Unlock()
		if finished {
			return
		}
		timer = time.AfterFunc(writeStallGrace, func() {
			tmu.Lock()
			defer tmu.Unlock()
			if !finished {
				_ = c.fail(fmt.Errorf("sftp client: write stalled: %w", context.Cause(ctx)))
			}
		})
	})
	defer func() {
		stop()
		tmu.Lock()
		defer tmu.Unlock()
		finished = true
		if timer != nil {
			timer.Stop()
		}
	}()
	if _, err := c.rwc.Write(frame); err != nil {
		_ = c.fail(fmt.Errorf("sftp client: write: %w", err))
		return c.Err()
	}
	return nil
}

// abandon gives up on a request. If the request was never sent, its slot is
// freed here; otherwise the reader frees it when the reply arrives.
func (c *Client) abandon(id uint32, cl *call) {
	c.mu.Lock()
	cur, ok := c.pending[id]
	if ok && cur == cl {
		cl.abandoned = true
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	// The reply (or the failure) was delivered after the caller stopped
	// waiting: the slot is ours to free.
	<-c.slot
}
