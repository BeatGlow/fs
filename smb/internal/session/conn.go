package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Response is one response message: its decoded header and the whole
// message from the first header byte, as received.
type Response struct {
	Header wire.Header
	Msg    []byte
}

type call struct {
	cmd       wire.Command
	ch        chan callResult // buffered, receives exactly once
	abandoned bool
}

type callResult struct {
	resp *Response
	err  error
}

// Conn is one SMB2 connection. It owns the transport and a reader
// goroutine that matches responses to requests by MessageId.
type Conn struct {
	cfg  Config
	log  logx.Logger
	rwc  io.ReadWriteCloser
	win  *window
	wsem chan struct{} // write lock, ctx-aware

	// multiCredit is set after negotiation when the server announced
	// SMB2_GLOBAL_CAP_LARGE_MTU (MS-SMB2 section 3.2.4.1.5).
	multiCredit atomic.Bool

	mu      sync.Mutex
	pending map[uint64]*call
	err     error

	negotiated *Negotiated // set once by Negotiate

	done   chan struct{}
	exited chan struct{}
	once   sync.Once
}

// NewConn starts a connection over rwc. The caller must call
// [Conn.Negotiate] first and [Conn.Close] when done.
func NewConn(rwc io.ReadWriteCloser, cfg Config) *Conn {
	cfg = cfg.resolved()
	c := &Conn{
		cfg:     cfg,
		log:     cfg.Logger,
		rwc:     rwc,
		win:     newWindow(),
		wsem:    make(chan struct{}, 1),
		pending: make(map[uint64]*call),
		done:    make(chan struct{}),
		exited:  make(chan struct{}),
	}
	go c.readLoop()
	return c
}

// Done is closed when the connection has failed or been closed.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err returns why the connection ended, or nil while it is up.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close closes the transport, fails pending calls with [ErrClosed] and
// waits for the reader goroutine. It is safe to call more than once.
func (c *Conn) Close() error {
	err := c.fail(ErrClosed)
	<-c.exited
	return err
}

// fail records cause, closes the transport and wakes every waiter. Only
// the first call has an effect.
func (c *Conn) fail(cause error) (closeErr error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = cause
		pend := c.pending
		c.pending = nil
		c.mu.Unlock()
		closeErr = c.rwc.Close()
		close(c.done)
		for _, cl := range pend {
			cl.ch <- callResult{err: cause}
		}
		if !errors.Is(cause, ErrClosed) {
			c.log.Debug(context.Background(), "smb connection down", slog.Any(logx.KeyErr, cause))
		}
	})
	return closeErr
}

func (c *Conn) readLoop() {
	defer close(c.exited)
	for {
		frame, err := readFrame(c.rwc, c.cfg.MaxFrame)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			_ = c.fail(fmt.Errorf("smb session: read: %w", err))
			return
		}
		if err := c.handleFrame(frame); err != nil {
			_ = c.fail(err)
			return
		}
	}
}

// handleFrame splits a received frame into its compounded responses
// (MS-SMB2 section 3.2.5.1.9) and delivers each one.
func (c *Conn) handleFrame(frame []byte) error {
	if len(frame) >= 4 && !bytes.Equal(frame[:4], wire.ProtocolSMB2) {
		// Transform and compression headers only follow a negotiation
		// that enabled them, which this version never does (section
		// 3.2.5.1: otherwise the client MUST disconnect).
		return fmt.Errorf("%w: protocol id % x", ErrProtocol, frame[:4])
	}
	for len(frame) > 0 {
		h, err := wire.DecodeHeader(frame)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		msg := frame
		frame = nil
		if h.NextCommand != 0 {
			next := int(h.NextCommand)
			if next%8 != 0 || next < wire.HeaderSize || next >= len(msg) {
				return fmt.Errorf("%w: NextCommand %d in a %d-byte frame", ErrProtocol, next, len(msg))
			}
			msg, frame = msg[:next], msg[next:]
		}
		if err := c.handleResponse(&Response{Header: h, Msg: msg}); err != nil {
			return err
		}
	}
	return nil
}

func (c *Conn) handleResponse(r *Response) error {
	h := &r.Header
	if !h.IsResponse() {
		return fmt.Errorf("%w: %v message without SERVER_TO_REDIR", ErrProtocol, h.Command)
	}
	// Credits granted by any response, interim or final, count (section
	// 3.2.5.1.4).
	c.win.grant(h.Credits)
	if h.MessageID == wire.UnsolicitedMessageID {
		// Only OPLOCK_BREAK is valid here, and this client never asks
		// for oplocks or leases; anything else is discarded as invalid
		// (section 3.2.5.1.2).
		c.log.Debug(context.Background(), "smb unsolicited message dropped", slog.String("command", h.Command.String()))
		return nil
	}
	if h.IsAsync() && h.Status == wire.StatusPending {
		// Interim response: the final one follows with the same
		// MessageId (section 3.2.5.1.5).
		return nil
	}
	c.mu.Lock()
	cl, ok := c.pending[h.MessageID]
	if ok {
		delete(c.pending, h.MessageID)
	}
	c.mu.Unlock()
	if !ok {
		c.log.Debug(context.Background(), "smb response for unknown request dropped",
			slog.Uint64("mid", h.MessageID), slog.String("command", h.Command.String()))
		return nil
	}
	if cl.abandoned {
		return nil
	}
	if h.Command != cl.cmd {
		// Section 3.2.5.1.8: fail the request; the connection survives.
		cl.ch <- callResult{err: fmt.Errorf("%w: %v response to a %v request", ErrProtocol, h.Command, cl.cmd)}
		return nil
	}
	cl.ch <- callResult{resp: r}
	return nil
}

// Request is one request to send. Body appends the message body to b; the
// header that offsets are measured from starts at b[base].
type Request struct {
	Command   wire.Command
	SessionID uint64
	TreeID    uint32
	Body      func(b []byte, base int) ([]byte, error)
}

// roundTrip sends req and waits for its response. It returns the response
// and the request message as sent (header to last byte, no transport
// header), which the pre-authentication hash needs. A response with an
// error status is returned as a *StatusError together with the response.
func (c *Conn) roundTrip(ctx context.Context, req *Request) (*Response, []byte, error) {
	if err := checkCommand(req.Command); err != nil {
		return nil, nil, err
	}
	if err := c.deadErr(); err != nil {
		return nil, nil, err
	}
	mid, err := c.win.acquire(ctx, c.done)
	if err != nil {
		if errors.Is(err, ErrClosed) {
			err = c.Err()
		}
		return nil, nil, err
	}
	h := wire.Header{
		Command:   req.Command,
		Credits:   1,
		MessageID: mid,
		SessionID: req.SessionID,
		TreeID:    req.TreeID,
	}
	if c.multiCredit.Load() {
		h.CreditCharge = 1
	}
	b := startFrame(nil)
	b = wire.AppendHeader(b, &h)
	if b, err = req.Body(b, frameHeaderSize); err != nil {
		return nil, nil, err
	}
	if err := finishFrame(b); err != nil {
		return nil, nil, err
	}

	cl := &call{cmd: req.Command, ch: make(chan callResult, 1)}
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return nil, nil, err
	}
	c.pending[mid] = cl
	c.mu.Unlock()

	if err := c.write(ctx, b); err != nil {
		c.forget(mid, cl)
		return nil, nil, err
	}
	select {
	case r := <-cl.ch:
		if r.err != nil {
			return nil, nil, r.err
		}
		if st := r.resp.Header.Status; st != wire.StatusSuccess && st != wire.StatusMoreProcessingRequired {
			return r.resp, b[frameHeaderSize:], &StatusError{Command: req.Command, Status: st}
		}
		return r.resp, b[frameHeaderSize:], nil
	case <-ctx.Done():
		c.abandon(mid, cl)
		return nil, nil, ctx.Err()
	}
}

func (c *Conn) deadErr() error {
	select {
	case <-c.done:
		return c.Err()
	default:
		return nil
	}
}

// write sends one frame under the write lock. A failed write kills the
// connection, since part of the frame may have gone out.
func (c *Conn) write(ctx context.Context, frame []byte) error {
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
	if _, err := c.rwc.Write(frame); err != nil {
		err = fmt.Errorf("smb session: write: %w", err)
		_ = c.fail(err)
		return err
	}
	return nil
}

// forget removes a request that was never sent.
func (c *Conn) forget(mid uint64, cl *call) {
	c.mu.Lock()
	if c.pending[mid] == cl {
		delete(c.pending, mid)
	}
	c.mu.Unlock()
}

// abandon gives up waiting for a sent request. The reader drops its
// response when it arrives. CANCEL is not sent yet.
func (c *Conn) abandon(mid uint64, cl *call) {
	c.mu.Lock()
	if c.pending[mid] == cl {
		cl.abandoned = true
	}
	c.mu.Unlock()
}
