package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Response is one response message: its decoded header and the whole
// message from the first header byte, as received.
type Response struct {
	Header wire.Header
	Msg    []byte

	// Encrypted is set when the response arrived in a TRANSFORM_HEADER.
	Encrypted bool
}

type call struct {
	cmd       wire.Command
	sessionID uint64
	treeID    uint32
	encrypted bool            // the request was sent encrypted
	ch        chan callResult // buffered, receives exactly once

	// maxResp is the largest response message accepted, in bytes.
	maxResp int

	// ids is the number of message ids the request took.
	ids uint64

	// asked is the CreditRequest the request carried, which is the most
	// an interim response may grant for it. The first request of a frame
	// asks for more than it takes, to refill the window, and a server
	// grants all of it in the interim response (MS-SMB2 section 3.3.4.3).
	asked uint64

	// signer verifies the response, nil when the request was not signed.
	// It is fixed when the request is sent, so a session that ends
	// meanwhile (its signer is dropped) still has its late answers
	// verified.
	signer *signer

	// closes is set when a later request of the same compound closes
	// the handle this one opens, so an abandoned CREATE needs no CLOSE.
	closes bool

	// detached is set for a request sent by Post. Unlike a request its
	// caller gave up on, it counts as in flight until expires (never,
	// when zero), so a request short of credits may wait for its answer.
	// The expiry timer wakes such waiters at that time; it is stopped
	// when the answer comes.
	detached bool
	expires  time.Time
	expiry   *time.Timer

	// interim is shared by the calls of one frame and signalled
	// (without blocking) on each interim response to any of them.
	interim chan struct{}

	// asyncID and abandoned are guarded by Conn.mu. asyncID is set by an
	// interim response (section 3.2.5.1.5).
	asyncID   uint64
	abandoned bool

	// interimCredited is set once an interim response has granted
	// credits for this request.
	interimCredited bool

	// longPoll is set for a request that may stay pending for as long as
	// the server likes (see Request.LongPoll).
	longPoll bool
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

	// slots holds one token per frame waiting for responses
	// (Config.MaxInFlight).
	slots chan struct{}

	// target is the number of unused message ids the client asks the
	// server to keep available; set by [Conn.Negotiate].
	target atomic.Uint32

	// cleanups counts CANCEL writes and CLOSE requests for orphaned
	// handles still running; [Conn.Close] waits for them.
	cleanups sync.WaitGroup

	// maxFrame is the largest transport frame the reader accepts, in
	// bytes. [Conn.Negotiate] lowers it to what the client can ask for.
	maxFrame atomic.Int64

	// lastRecv is when the reader last received a verified response to a
	// pending request, in Unix nanoseconds. Frames that match no request
	// or fail verification do not count: anyone on the path can send
	// those, and they must not hide a dead link from the keepalive.
	lastRecv atomic.Int64

	// multiCredit is set after negotiation when the server announced
	// SMB2_GLOBAL_CAP_LARGE_MTU (MS-SMB2 section 3.2.4.1.5).
	multiCredit atomic.Bool

	mu      sync.Mutex
	pending map[uint64]*call
	signers map[uint64]*signer        // by SessionId, for signed sessions
	crypts  map[uint64]*sessionCrypto // by SessionId, for 3.x user sessions
	err     error

	negotiated *Negotiated // set once by Negotiate

	// validated is set once FSCTL_VALIDATE_NEGOTIATE_INFO has been answered
	// and verified. valGate (one token) is held while one is in flight, so
	// other tree connects wait for its verdict.
	validated atomic.Bool
	valGate   chan struct{}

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
		valGate: make(chan struct{}, 1),
		slots:   make(chan struct{}, cfg.MaxInFlight),
		pending: make(map[uint64]*call),
		signers: make(map[uint64]*signer),
		crypts:  make(map[uint64]*sessionCrypto),
		done:    make(chan struct{}),
		exited:  make(chan struct{}),
	}
	c.maxFrame.Store(int64(cfg.maxFrame))
	go c.readLoop()
	return c
}

// LastReceive returns when the last frame arrived from the server, or the
// zero time before the first.
func (c *Conn) LastReceive() time.Time {
	if ns := c.lastRecv.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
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
	c.cleanups.Wait()
	return err
}

// fail records cause, closes the transport and wakes every waiter. Only
// the first call has an effect. Done is closed in the same critical section
// that sets the error, so a caller that sees the error also sees Done
// closed and can treat the connection as dead (and reconnect) at once.
func (c *Conn) fail(cause error) (closeErr error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = cause
		pend := c.pending
		c.pending = nil
		close(c.done)
		c.mu.Unlock()
		closeErr = c.rwc.Close()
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
		frame, err := readFrame(c.rwc, int(c.maxFrame.Load()))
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
	encrypted := false
	if len(frame) >= 4 && bytes.Equal(frame[:4], wire.ProtocolTransform) {
		plain, err := c.decrypt(frame)
		if err != nil {
			return err
		}
		frame, encrypted = plain, true
	}
	if len(frame) >= 4 && !bytes.Equal(frame[:4], wire.ProtocolSMB2) {
		// Compression is never negotiated (section 3.2.5.1: otherwise
		// the client MUST disconnect).
		return fmt.Errorf("%w: protocol id % x", ErrProtocol, frame[:4])
	}
	for n := 0; len(frame) > 0; n++ {
		h, err := wire.DecodeHeader(frame)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		msg := frame
		frame = nil
		if h.NextCommand != 0 {
			// Compare as uint64: int(NextCommand) is negative on 32-bit
			// platforms for values of 0x80000000 and up. Windows may set
			// the last message's NextCommand to its own length (section
			// 3.3.4.1.3, footnote 236); that ends the frame.
			next := uint64(h.NextCommand)
			if next%8 != 0 || next < wire.HeaderSize || next > uint64(len(msg)) {
				return fmt.Errorf("%w: NextCommand %d in a %d-byte frame", ErrProtocol, next, len(msg))
			}
			msg, frame = msg[:next], msg[next:]
		}
		compound := n > 0 || len(frame) > 0
		if err := c.handleResponse(&Response{Header: h, Msg: msg, Encrypted: encrypted}, compound); err != nil {
			return err
		}
	}
	return nil
}

// handleResponse delivers one response. compound is set when it is one of
// several messages of its frame.
func (c *Conn) handleResponse(r *Response, compound bool) error {
	h := &r.Header
	if !h.IsResponse() {
		return fmt.Errorf("%w: %v message without SERVER_TO_REDIR", ErrProtocol, h.Command)
	}
	// Waiters for credits are woken on return, after the request has
	// left the pending table, so a waiter that sees no credits and
	// nothing in flight has seen the last grant.
	defer c.win.wake()
	if h.MessageID == wire.UnsolicitedMessageID {
		// Only OPLOCK_BREAK is valid here, and this client never asks
		// for oplocks or leases; anything else is discarded as invalid
		// (section 3.2.5.1.2). Its credits are not counted: nothing
		// vouches for it.
		c.log.Debug(context.Background(), "smb unsolicited message dropped", slog.String("command", h.Command.String()))
		return nil
	}
	if h.IsAsync() && h.Status == wire.StatusPending {
		c.interim(r)
		return nil
	}
	c.mu.Lock()
	cl := c.pending[h.MessageID]
	c.mu.Unlock()
	if cl == nil {
		if compound {
			// A server answers a compound in one frame, so a message in
			// it that answers nothing is not an honest one. Dropping it
			// would also keep the whole frame alive behind the response
			// that is delivered.
			return fmt.Errorf("%w: %v response with unknown message id %d in a compound frame", ErrProtocol, h.Command, h.MessageID)
		}
		c.log.Debug(context.Background(), "smb response for unknown request dropped",
			slog.Uint64("mid", h.MessageID), slog.String("command", h.Command.String()))
		return nil
	}
	if err := checkResponse(r, cl, cl.signer); err != nil {
		c.settle(h.MessageID, cl, callResult{err: err})
		return err
	}
	c.lastRecv.Store(time.Now().UnixNano())
	// Credits granted by a response matched to its request, and verified
	// on a signed session, count (section 3.2.5.1.4). They are added
	// before the caller gets its result, so a request it sends next
	// finds them.
	c.win.add(h.Credits)
	res := callResult{resp: r}
	if h.Command != cl.cmd {
		// Section 3.2.5.1.8: fail the request; the connection survives.
		res = callResult{err: fmt.Errorf("%w: %v response to a %v request", ErrProtocol, h.Command, cl.cmd)}
	}
	if !c.settle(h.MessageID, cl, res) {
		return nil
	}
	// The caller gave up on this request.
	if h.Status != wire.StatusSuccess && c.log.Enabled(context.Background(), slog.LevelDebug) {
		c.log.Debug(context.Background(), "smb response to an abandoned request",
			slog.String("command", h.Command.String()), slog.String("status", h.Status.String()))
	}
	if res.resp != nil {
		c.closeOrphan(cl, r)
	}
	return nil
}

// checkResponse checks r, the response to cl, before anything in it is
// trusted. sg verifies cl's session, or is nil for an unsigned one. Every
// failure ends the connection.
func checkResponse(r *Response, cl *call, sg *signer) error {
	h := &r.Header
	if len(r.Msg) > cl.maxResp {
		// Far more than the request allows: a server must not make the
		// client hold on to it.
		return fmt.Errorf("%w: %d-byte %v response, limit %d", ErrProtocol, len(r.Msg), h.Command, cl.maxResp)
	}
	if cl.encrypted && !r.Encrypted {
		// An answer to an encrypted request must be encrypted too, or
		// anyone on the path could have written it.
		return fmt.Errorf("%w: unencrypted %v response to an encrypted request", ErrProtocol, h.Command)
	}
	if r.Encrypted && h.SessionID != cl.sessionID {
		// The keys of another session on this connection sealed it; it
		// cannot answer a request of this one.
		return fmt.Errorf("%w: encrypted %v response of session %#x to a request of %#x", ErrProtocol, h.Command, h.SessionID, cl.sessionID)
	}
	if sg != nil && !r.Encrypted {
		// Every response in a signed session must verify (MS-SMB2
		// section 3.2.5.1.3). Encryption authenticates the message
		// instead (section 3.2.5.1.1.1).
		if err := sg.verify(r.Msg); err != nil {
			return fmt.Errorf("%w: %v response: %w", ErrProtocol, h.Command, err)
		}
	}
	return nil
}

// settle removes the request with id mid from the pending table and hands
// res to its caller. It reports whether the caller had abandoned the
// request, in which case res is dropped. Handing over under c.mu means
// that once abandon finds the request gone, its result is in cl.ch.
func (c *Conn) settle(mid uint64, cl *call, res callResult) (abandoned bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending[mid] != cl {
		// fail took it and delivered its own error.
		return false
	}
	delete(c.pending, mid)
	if cl.expiry != nil {
		cl.expiry.Stop()
	}
	if cl.abandoned {
		return true
	}
	cl.ch <- res
	return false
}

// closeOrphan closes the handle a successful CREATE response opened when
// no caller will: the request was abandoned, or its compound failed before
// the caller saw the response. A CLOSE later in the same compound does it
// already. The CLOSE is posted in the background, bounded by closeTimeout;
// [Conn.Close] waits for it.
func (c *Conn) closeOrphan(cl *call, r *Response) {
	if cl.cmd != wire.CmdCreate || cl.closes || r.Header.Command != wire.CmdCreate || r.Header.Status != wire.StatusSuccess {
		return
	}
	cr, err := wire.DecodeCreateResponse(r.Msg)
	if err != nil {
		c.log.Debug(context.Background(), "smb orphaned handle not closed", slog.Any(logx.KeyErr, err))
		return
	}
	id := cr.FileID
	req := &Request{
		Command:   wire.CmdClose,
		SessionID: cl.sessionID,
		TreeID:    cl.treeID,
		Body: func(b []byte, base int) ([]byte, error) {
			return wire.AppendCloseRequest(b, base, id, 0)
		},
	}
	c.mu.Lock()
	if c.err != nil {
		// The connection is gone and the server closes the handle.
		c.mu.Unlock()
		return
	}
	c.cleanups.Add(1)
	c.mu.Unlock()
	go func() {
		defer c.cleanups.Done()
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		if err := c.Post(ctx, req); err != nil {
			c.log.Debug(ctx, "smb orphaned handle not closed", slog.Any(logx.KeyErr, err))
		}
	}()
}

// Request is one request to send. Body appends the message body to b; the
// header that offsets are measured from starts at b[base].
type Request struct {
	Command wire.Command

	// pipe is set for requests on a named pipe share (IPC$), where the
	// allow-list lets the srvsvc pipe be opened for writing.
	pipe bool

	SessionID uint64
	TreeID    uint32

	// Size is the larger of the payload the request carries and the
	// largest response payload it allows, in bytes. It sets the
	// CreditCharge of READ, IOCTL and QUERY_DIRECTORY requests (MS-SMB2
	// section 3.1.5.2); 0 means at most 64 KiB. A response message
	// larger than Size (at least 64 KiB) plus respOverhead fails the
	// connection with [ErrProtocol].
	Size uint32

	// LongPoll marks a request the server completes when something
	// happens, such as CHANGE_NOTIFY, and that must be sent alone. It has
	// to be answered or acknowledged with an interim response within
	// Config.CallTimeout; after that, only the caller's context or the
	// end of the connection stops the wait, and the request does not hold
	// one of the MaxInFlight slots or keep the connection from counting as
	// idle.
	LongPoll bool

	Body func(b []byte, base int) ([]byte, error)
}

// creditUnit is the payload one credit pays for (section 3.1.5.2).
const creditUnit = 64 << 10

// respOverhead is what a response message may hold beyond the payload its
// request allows: the header, the fixed body, padding and small variable
// parts such as an IOCTL's echoed input.
const respOverhead = 4 << 10

// respLimit returns the largest response message accepted for a request
// of the given Size.
func respLimit(size uint32) int { return int(max(size, creditUnit)) + respOverhead }

// compoundSlack is the room a frame leaves beyond its two largest
// responses: the other messages of a compound and the TRANSFORM_HEADER.
const compoundSlack = 128 << 10

// frameLimit returns the largest frame the reader accepts once the
// server's limits are known: two responses of the largest size the client
// can ask for (a listing compounds two QUERY_DIRECTORY requests), plus
// compoundSlack.
func frameLimit(n *Negotiated, multiCredit bool) int {
	largest := uint32(creditUnit)
	if multiCredit {
		largest = max(largest, min(max(n.MaxReadSize, n.MaxTransactSize), maxReadCharge*creditUnit))
	}
	return 2*respLimit(largest) + compoundSlack
}

// maxReadCharge is the CreditCharge of the largest read the client sends,
// 8 MiB.
const maxReadCharge = 128

// minCreditTarget is the fewest unused message ids the client asks the
// server to keep available.
const minCreditTarget = 64

// charge returns r's CreditCharge and the number of message ids it takes
// (sections 3.2.4.1.5 and 3.1.5.2).
func (c *Conn) charge(r *Request) (charge uint16, ids uint64) {
	if !c.multiCredit.Load() {
		return 0, 1
	}
	switch r.Command {
	case wire.CmdRead, wire.CmdIoctl, wire.CmdQueryDirectory:
		if r.Size > creditUnit {
			n := (r.Size-1)/creditUnit + 1
			return uint16(n), uint64(n) //nolint:gosec // Size < 2^32, so n < 2^16
		}
	}
	return 1, 1
}

// MultiCredit reports whether requests may carry more than 64 KiB
// (SMB2_GLOBAL_CAP_LARGE_MTU on SMB 2.1 or later).
func (c *Conn) MultiCredit() bool { return c.multiCredit.Load() }

// roundTrip sends one request and waits for its response. It returns the
// response and the request message as sent (header to last byte, no
// transport header), which the pre-authentication hash needs. A response
// with an error status other than STATUS_MORE_PROCESSING_REQUIRED is
// returned as a [*StatusError] together with the response.
func (c *Conn) roundTrip(ctx context.Context, req *Request) (*Response, []byte, error) {
	resps, sent, err := c.send(ctx, []*Request{req}, false)
	if err != nil {
		return nil, nil, err
	}
	r := resps[0]
	if st := r.Header.Status; st != wire.StatusSuccess && st != wire.StatusMoreProcessingRequired {
		return r, sent[0], &StatusError{Command: req.Command, Status: st}
	}
	return r, sent[0], nil
}

// Compound sends reqs as one related compound chain (MS-SMB2 section
// 3.2.4.1.4) and returns one response per request, in order. Statuses are
// not interpreted: a failed request has a response with an error status,
// and the server fails the related requests after it with the same one.
//
// When ctx ends or a response does not come within Config.CallTimeout,
// the requests still unanswered are cancelled (section 3.2.4.24) and
// Compound returns ctx.Err() or [ErrTimeout].
func (c *Conn) Compound(ctx context.Context, reqs ...*Request) ([]*Response, error) {
	resps, _, err := c.send(ctx, reqs, false)
	return resps, err
}

// Post sends reqs like [Conn.Compound] but does not wait for the
// responses: the reader drops them when they arrive, counting their
// credits and logging a failure status at Debug. ctx bounds only the
// wait for credits and the write.
func (c *Conn) Post(ctx context.Context, reqs ...*Request) error {
	_, _, err := c.send(ctx, reqs, true)
	return err
}

// send writes reqs in one transport frame, compounded when there is more
// than one, and waits for all responses unless detach is set.
func (c *Conn) send(ctx context.Context, reqs []*Request, detach bool) ([]*Response, [][]byte, error) {
	fl, err := c.start(ctx, reqs, detach)
	if err != nil {
		return nil, nil, err
	}
	defer fl.release()
	if detach {
		return nil, nil, nil
	}
	resps, err := c.wait(ctx, fl.calls, fl.mids)
	if err != nil {
		return nil, nil, err
	}
	return resps, fl.sent, nil
}

// flight is a frame that has been written and awaits its responses.
type flight struct {
	calls []*call
	mids  []uint64

	// sent holds the request messages as written.
	sent [][]byte

	// release gives back the in-flight slot the frame holds, if any.
	release func()
}

// start writes reqs in one transport frame and returns the calls to wait
// for. The frame holds one of the MaxInFlight slots until the caller
// calls release, unless it is a detached or long-poll request, which holds
// none once start returns.
func (c *Conn) start(ctx context.Context, reqs []*Request, detach bool) (*flight, error) {
	if len(reqs) == 0 {
		return nil, errors.New("smb session: empty request list")
	}
	for _, r := range reqs {
		if err := checkCommand(r.Command); err != nil {
			return nil, err
		}
		if r.LongPoll && len(reqs) != 1 {
			return nil, errors.New("smb session: a long-poll request must be sent alone")
		}
	}
	if err := c.deadErr(); err != nil {
		return nil, err
	}
	charges := make([]uint16, len(reqs))
	ids := make([]uint64, len(reqs))
	var total uint64
	for i, r := range reqs {
		charges[i], ids[i] = c.charge(r)
		total += ids[i]
	}
	if total > maxCredits {
		return nil, fmt.Errorf("%w: a frame needing %d message ids", ErrNoCredits, total)
	}
	need := 0
	for _, r := range reqs {
		need += respLimit(r.Size)
	}
	if limit := c.maxFrame.Load(); int64(need) > limit {
		// The reader would refuse the answer.
		return nil, fmt.Errorf("smb session: responses of up to %d bytes in one frame, limit %d", need, limit)
	}
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, c.Err()
	}
	held := true
	defer func() {
		if held {
			<-c.slots
		}
	}()
	first, err := c.win.acquire(ctx, c.done, total, c.idle)
	if err != nil {
		if errors.Is(err, ErrClosed) {
			err = c.Err()
		}
		return nil, err
	}
	// Each request asks for the ids it uses; the first also asks to
	// refill the window to the target (section 3.2.4.1.2).
	target := uint64(max(c.target.Load(), minCreditTarget))
	deficit := target - min(c.win.available(), target)
	b := startFrame(nil)
	starts := make([]int, len(reqs))
	mids := make([]uint64, len(reqs))
	asked := make([]uint64, len(reqs))
	mid := first
	for i, r := range reqs {
		if i > 0 {
			// Pad the previous message to 8 bytes and point its
			// NextCommand here.
			b = pad8frame(b)
			le32(b[starts[i-1]+20:], uint32(len(b)-starts[i-1])) //nolint:gosec // frames are below 16 MiB
		}
		starts[i] = len(b)
		mids[i] = mid
		ask := ids[i]
		if i == 0 {
			ask += deficit
		}
		asked[i] = min(ask, maxCredits)
		h := wire.Header{
			Command:      r.Command,
			CreditCharge: charges[i],
			Credits:      uint16(asked[i]), //nolint:gosec // at most maxCredits
			MessageID:    mid,
			SessionID:    r.SessionID,
			TreeID:       r.TreeID,
		}
		mid += ids[i]
		if i > 0 {
			h.Flags = wire.FlagRelatedOperations
		}
		b = wire.AppendHeader(b, &h)
		if b, err = r.Body(b, starts[i]); err != nil {
			return nil, err
		}
		if err := checkMessage(r, b[starts[i]:]); err != nil {
			return nil, err
		}
	}
	if err := finishFrame(b); err != nil {
		return nil, err
	}
	sent := make([][]byte, len(reqs))
	for i := range reqs {
		end := len(b)
		if i+1 < len(reqs) {
			end = starts[i+1]
		}
		sent[i] = b[starts[i]:end]
	}
	c.mu.Lock()
	cr, err := c.crypterFor(reqs)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	signers := make([]*signer, len(reqs))
	for i, r := range reqs {
		if cr != nil {
			// Encrypted messages are not signed (section 3.2.4.1.1).
			break
		}
		if sg := c.signers[r.SessionID]; sg != nil {
			signers[i] = sg
			// The signature covers the message and its padding (MS-SMB2
			// section 3.1.4.1), so it is computed after NextCommand is set.
			if err := sg.sign(sent[i], false); err != nil {
				c.mu.Unlock()
				return nil, err
			}
		}
	}
	c.mu.Unlock()

	calls := make([]*call, len(reqs))
	interim := make(chan struct{}, 1)
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return nil, err
	}
	closed := false
	for i := len(reqs) - 1; i >= 0; i-- {
		r := reqs[i]
		calls[i] = &call{
			cmd: r.Command, sessionID: r.SessionID, treeID: r.TreeID, encrypted: cr != nil,
			ch: make(chan callResult, 1), interim: interim, abandoned: detach,
			maxResp: respLimit(r.Size), closes: closed, detached: detach,
			ids: ids[i], asked: asked[i], signer: signers[i], longPoll: r.LongPoll,
		}
		closed = closed || r.Command == wire.CmdClose
		if detach && c.cfg.CallTimeout > 0 {
			calls[i].expires = time.Now().Add(c.cfg.CallTimeout)
			calls[i].expiry = time.AfterFunc(c.cfg.CallTimeout, c.win.wake)
		}
		c.pending[mids[i]] = calls[i]
	}
	c.mu.Unlock()

	if cr != nil {
		// Section 3.1.4.3: the whole frame, compound included, becomes one
		// encrypted message.
		if b, err = cr.Seal(startFrame(make([]byte, 0, len(b)+wire.TransformHeaderSize+16)), b[frameHeaderSize:]); err == nil {
			err = finishFrame(b)
		}
		if err != nil {
			for i, cl := range calls {
				c.forget(mids[i], cl)
			}
			return nil, err
		}
	}
	if err := c.write(ctx, b); err != nil {
		for i, cl := range calls {
			c.forget(mids[i], cl)
		}
		return nil, err
	}
	fl := &flight{calls: calls, mids: mids, sent: sent, release: func() {}}
	if !detach && !reqs[0].LongPoll {
		// The caller waits for the answers and gives the slot back.
		held = false
		fl.release = func() { <-c.slots }
	}
	return fl, nil
}

// pendingFactor stretches CallTimeout for a request the server has
// answered with STATUS_PENDING: the server is alive and working on it
// (section 3.2.5.1.5 lets the client extend its timer).
const pendingFactor = 8

// wait collects the responses to calls, sent with message ids mids. The
// first interim response, which arrives within CallTimeout, moves the
// deadline to pendingFactor times CallTimeout from its arrival; later ones
// do not, so a server cannot hold a request for ever. On timeout or when
// ctx ends, the calls still unanswered are cancelled.
func (c *Conn) wait(ctx context.Context, calls []*call, mids []uint64) ([]*Response, error) {
	var expired <-chan time.Time
	var timer *time.Timer
	if d := c.cfg.CallTimeout; d > 0 {
		timer = time.NewTimer(d)
		defer timer.Stop()
		expired = timer.C
	}
	extended := false
	resps := make([]*Response, len(calls))
	for i, cl := range calls {
		for resps[i] == nil {
			select {
			case r := <-cl.ch:
				if r.err != nil {
					c.giveUp(calls, mids, resps, i+1, false)
					return nil, r.err
				}
				resps[i] = r.resp
			case <-cl.interim:
				if cl.longPoll && expired != nil {
					// The server has taken the request and will answer
					// when it has something to say.
					timer.Stop()
					expired = nil
				} else if timer != nil && !extended {
					extended = true
					timer.Reset(pendingFactor * c.cfg.CallTimeout)
				}
			case <-expired:
				c.giveUp(calls, mids, resps, i, true)
				c.log.Debug(ctx, "smb request timed out", slog.String("command", cl.cmd.String()))
				return nil, ErrTimeout
			case <-ctx.Done():
				c.giveUp(calls, mids, resps, i, true)
				return nil, ctx.Err()
			}
		}
	}
	return resps, nil
}

// giveUp abandons calls[i:], sent with ids mids[i:], and cancels those
// still unanswered when cancel is set. resps[:i] are the responses already
// received. The caller never learns of a handle that a CREATE of the
// compound opened, so it is closed here when the answer is in resps or
// arrived in the meantime, and by the reader when it comes later.
func (c *Conn) giveUp(calls []*call, mids []uint64, resps []*Response, i int, cancel bool) {
	for j := i; j < len(calls); j++ {
		c.abandon(mids[j], calls[j], cancel)
	}
	for j, cl := range calls {
		r := resps[j]
		if j >= i {
			// A call abandon found already answered has its result
			// here (see settle); a live one is now the reader's.
			select {
			case res := <-cl.ch:
				r = res.resp
			default:
			}
		}
		if r != nil {
			c.closeOrphan(cl, r)
		}
	}
}

// idle reports whether no request that may still be answered is waiting
// for a response. Requests the caller gave up on do not count: a server
// may never answer them. Posted requests count until they expire.
func (c *Conn) idle() bool {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, cl := range c.pending {
		if cl.longPoll {
			// It waits for an event, not for credits.
			continue
		}
		if !cl.abandoned || (cl.detached && (cl.expires.IsZero() || now.Before(cl.expires))) {
			return false
		}
	}
	return true
}

func pad8frame(b []byte) []byte {
	for (len(b)-frameHeaderSize)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

func le32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }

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
	if d, ok := c.rwc.(interface{ SetWriteDeadline(time.Time) error }); ok && c.cfg.CallTimeout > 0 {
		// A peer that stops reading must not hold the write lock for ever.
		_ = d.SetWriteDeadline(time.Now().Add(c.cfg.CallTimeout))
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
// response when it arrives. With cancel set, a request still unanswered
// is also cancelled.
func (c *Conn) abandon(mid uint64, cl *call, cancel bool) {
	c.mu.Lock()
	live := c.pending[mid] == cl
	if live {
		cl.abandoned = true
	}
	asyncID := cl.asyncID
	c.mu.Unlock()
	if !live {
		return
	}
	// The request no longer counts as in flight: a request waiting for
	// credits must look again.
	c.win.wake()
	if cancel {
		c.cancel(mid, asyncID, cl)
	}
}
