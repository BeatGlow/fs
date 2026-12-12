package smb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

const (
	// maxRetries is how many times one operation runs again on a new
	// connection.
	maxRetries = 3

	// maxTimeouts is how many timeouts in a row tear the connection down.
	maxTimeouts = 2

	// backoffStart and backoffMax bound the wait between redials.
	backoffStart = 100 * time.Millisecond
	backoffMax   = 2 * time.Second
)

// link is one connection to the server with its sessions and trees. A
// reconnect replaces the whole link: the server keeps nothing of the old
// one (the client asks for no durable handles), so files opened on an
// older link open again on the new one (see File.handle).
type link struct {
	// gen is 1 for the first link and grows with each reconnect.
	gen  uint64
	conn *session.Conn

	// timeouts counts the calls in a row on this link that timed out.
	timeouts atomic.Int32

	// Share mode: the one tree and its client.
	tree *session.Tree
	cl   *client.Client

	// Guarded by core.mu.
	sess     *session.Session
	weak     bool                  // sess is anonymous, guest or unsigned
	sessions []*session.Session    // every session, logged off by Close
	ipc      *session.Tree         // host mode
	shares   map[string]*shareConn // host mode, by lower-case name

	// changed marks a link to a server whose identity differs from the
	// first link's (see core.dialLink). Only an FS that was never signed
	// gets one; its session is anonymous, and no credentials are sent on
	// it.
	changed bool

	// remote is the "ip:port" of the server, for credential requests.
	remote string
}

// dead reports whether the link's connection has failed or been closed.
func (k *link) dead() bool {
	select {
	case <-k.conn.Done():
		return true
	default:
		return false
	}
}

// weakSession reports whether s is anonymous, guest, unsigned or logged in
// with an empty password: a session without integrity, which a share may
// refuse where a user session would be let in.
func weakSession(s *session.Session) bool {
	return s.IsGuest() || s.IsAnonymous() || !s.Signed() || s.Weak
}

// dialLink connects to the server, negotiates, logs in and connects to the
// FS's share (IPC$ in host mode), all within DialTimeout. The first link
// runs the full login policy; later ones log in again as before (see
// login.relogin).
//
// A reconnect must not hand the saved credentials to another machine, nor
// serve an FS that was signed from an unsigned session. With the default
// dialer, every redial goes to the IP address the first dial reached, so a
// spoofed mDNS or DNS answer after a forced disconnect cannot redirect it
// (ARP spoofing can). When the server's GUID or dialect differ from the
// first link's, the redial fails with [ErrServerChanged] before any login if
// a signed session existed, and logs in anonymously only otherwise (see
// login.reloginChanged). A relogin that gives an unsigned session fails
// the same way.
func (c *core) dialLink(ctx context.Context, first bool) (_ *link, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.dialTimeout)
	defer cancel()
	// Close ends a dial in progress, so no login goes out after it.
	stopClose := context.AfterFunc(c.closeCtx, cancel)
	defer stopClose()
	addr := c.addr
	if c.pinned != "" {
		addr = c.pinned
	}
	nc, err := c.dialer(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("smb: %w", err)
	}
	conn := session.NewConn(nc, c.sessCfg)
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()
	// The context bounds the whole login, also inside a single read.
	stop := context.AfterFunc(ctx, func() { _ = nc.SetDeadline(time.Now()) })
	defer stop()
	n, err := conn.Negotiate(ctx)
	if err != nil {
		return nil, c.negotiateError(err)
	}
	// SMB 2.x is only offered when the caller asked for it. It has no
	// encryption, so signing is all that protects the data. The warning is
	// once per FS, not per link: a reconnect that negotiates a different
	// dialect does not repeat it (a signed FS refuses such a server anyway).
	if !n.Dialect.Is3() {
		c.smb2Warn.Do(func() {
			c.log.Warn(ctx, "server offers only SMB "+n.Dialect.String()+"; no encryption, signing is the only protection",
				slog.String(logx.KeyVersion, n.Dialect.String()))
		})
	}
	changed := !first && (n.ServerGUID != c.serverGUID || n.Dialect != c.dialect)
	connectTo := c.urlShare
	if c.host {
		connectTo = ipcShare
	}
	remote := addr
	if ra := nc.RemoteAddr(); ra != nil {
		remote = ra.String()
	}
	login := func(ctx context.Context, conn *session.Conn, share string) (*session.Session, *session.Tree, error) {
		return c.l.connect(ctx, conn, remote, share)
	}
	switch {
	case changed && c.signed.Load():
		// A signed FS never falls back to an anonymous session, and a
		// server that differs gets no login at all.
		c.log.Warn(ctx, "smb server changed since the first connection; refusing to log in",
			slog.String(logx.KeyHost, addr), slog.String(logx.KeyVersion, n.Dialect.String()))
		return nil, errChangedSigned
	case changed:
		c.log.Warn(ctx, "smb server changed since the first connection; logging in anonymously only",
			slog.String(logx.KeyHost, addr), slog.String(logx.KeyVersion, n.Dialect.String()))
		login = c.l.reloginChanged
	case !first:
		login = c.l.relogin
	}
	sess, tree, err := login(ctx, conn, connectTo)
	if err != nil {
		if !first && c.signed.Load() && errors.Is(err, errInsecureGuest) {
			err = fmt.Errorf("%w: the server now answers the login with a guest session: %w", ErrServerChanged, err)
		}
		return nil, convertLogin(err)
	}
	if !first && c.signed.Load() && weakSession(sess) {
		_ = sess.Logoff(ctx)
		return nil, errChangedWeak
	}
	k := &link{conn: conn, sess: sess, weak: weakSession(sess), sessions: []*session.Session{sess}, changed: changed, remote: remote}
	if c.host {
		k.ipc, k.shares = tree, make(map[string]*shareConn)
	} else {
		k.tree = tree
		if k.cl, err = client.New(ctx, tree, c.cfg); err != nil {
			return nil, err
		}
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if !k.weak {
		c.signed.Store(true)
	}
	if first {
		c.serverGUID, c.dialect = n.ServerGUID, n.Dialect
		if ta, ok := nc.RemoteAddr().(*net.TCPAddr); ok && c.pin {
			c.pinned = ta.String()
		}
	}
	return k, nil
}

// negotiateError returns a refused NEGOTIATE as an [*Error], so that
// STATUS_NOT_SUPPORTED, the answer when the server shares no dialect with
// the offer (MS-SMB2 3.3.5.4), matches [errors.ErrUnsupported]. When the
// offer had no 2.x dialect it adds a hint, since the server may implement
// only SMB 2.x.
func (c *core) negotiateError(err error) error {
	var se *session.StatusError
	if !errors.As(err, &se) {
		return err
	}
	serr := &Error{Op: se.Command.String(), Status: uint32(se.Status)}
	if se.Status != wire.StatusNotSupported || slices.ContainsFunc(c.sessCfg.Dialects, func(d wire.Dialect) bool { return !d.Is3() }) {
		return fmt.Errorf("smb: %w", serr)
	}
	return fmt.Errorf("smb: server offers no SMB 3 dialect; vers=all allows 2.x, which has no encryption: %w", serr)
}

var (
	errChangedSigned = fmt.Errorf("%w: the FS was signed before and the server's GUID or dialect differ now; no login was sent, open the FS again", ErrServerChanged)
	errChangedWeak   = fmt.Errorf("%w: the FS was signed before and the server now gives an unsigned session; open the FS again", ErrServerChanged)
)

// install makes k the current link and starts its keepalive. It fails
// when the FS was closed meanwhile.
func (c *core) install(k *link) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		_ = k.conn.Close()
		return fs.ErrClosed
	}
	c.gen++
	k.gen = c.gen
	c.cur = k
	// Started under mu, so Close (which sets closed under mu before it
	// waits) never sees the WaitGroup grow while it waits.
	c.keepAlive(k)
	return nil
}

// live returns the current link if its connection works, or nil.
func (c *core) live() (*link, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return nil, fs.ErrClosed
	}
	if c.cur != nil && !c.cur.dead() {
		return c.cur, nil
	}
	return nil, nil
}

// link returns the live link, dialing again if the current one died, but
// not past deadline. Concurrent callers wait for one redial.
func (c *core) link(ctx context.Context, deadline time.Time) (*link, error) {
	if k, err := c.live(); k != nil || err != nil {
		return k, err
	}
	select {
	case c.dialSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, fs.ErrClosed
	}
	defer func() { <-c.dialSem }()
	if k, err := c.live(); k != nil || err != nil {
		return k, err
	}
	return c.redial(ctx, deadline)
}

// redial dials until a new link is up, deadline has passed or the failure
// is one that retrying cannot fix. No dial runs past deadline.
func (c *core) redial(ctx context.Context, deadline time.Time) (*link, error) {
	c.mu.Lock()
	cause := c.cur.conn.Err()
	c.mu.Unlock()
	if c.retryTimeout <= 0 {
		err := fmt.Errorf("%w and reconnecting is disabled: %w", ErrConnLost, cause)
		c.reportGaveUp(context.Background(), err)
		return nil, err
	}
	c.state.Set(stateReconnecting, cause)
	k, err := c.redialLoop(ctx, deadline)
	if err == nil {
		c.state.Set(stateConnected, nil)
	} else {
		c.reportGaveUp(ctx, err)
	}
	return k, err
}

// redialLoop dials until a new link is up; see [core.redial].
func (c *core) redialLoop(ctx context.Context, deadline time.Time) (*link, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	backoff := backoffStart
	for attempt := 1; ; attempt++ {
		if c.closed.Load() {
			return nil, fs.ErrClosed
		}
		k, err := c.dialLink(ctx, false)
		if err == nil {
			if err := c.install(k); err != nil {
				return nil, err
			}
			c.log.Debug(ctx, "smb reconnected", slog.Int(logx.KeyAttempt, attempt), slog.Uint64("gen", k.gen))
			return k, nil
		}
		if c.closed.Load() {
			return nil, fs.ErrClosed
		}
		if cerr := ctx.Err(); cerr != nil {
			// The caller or RetryTimeout gave up; that is the cause, not
			// the refused dial.
			return nil, fmt.Errorf("smb: reconnect: %w: %w", cerr, err)
		}
		if permanent(err) {
			return nil, fmt.Errorf("smb: reconnect: %w", err)
		}
		if time.Until(deadline) < backoff {
			return nil, fmt.Errorf("%w: reconnect: %w", ErrConnLost, err)
		}
		c.log.Debug(ctx, "smb reconnect failed", slog.Int(logx.KeyAttempt, attempt), slog.Any(logx.KeyErr, err))
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, fmt.Errorf("smb: reconnect: %w", ctx.Err())
		case <-c.done:
			t.Stop()
			return nil, fs.ErrClosed
		}
		backoff = min(backoff*2, backoffMax)
	}
}

// permanent reports whether a failed redial cannot succeed by retrying: the
// login or the share was refused, or the server broke the protocol.
func permanent(err error) bool {
	return errors.Is(err, ErrAuth) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrServerChanged) || errors.Is(err, errReloginLost) ||
		errors.Is(err, session.ErrProtocol) || errors.Is(err, session.ErrDowngrade)
}

// invalidate closes k's connection, so the next operation dials again.
func (c *core) invalidate(k *link, why error) {
	c.log.Debug(context.Background(), "smb connection dropped", slog.Uint64("gen", k.gen), slog.Any(logx.KeyErr, why))
	_ = k.conn.Close()
}

// call runs fn on the live link. When the link dies under fn, or the server
// reports that the session or tree is gone, call dials again and runs fn
// once more, up to maxRetries times and RetryTimeout in all; fn must be
// safe to repeat. Two calls in a row that time out tear the connection
// down, so the next one reconnects. A server that broke the protocol is
// not retried.
func (c *core) call(ctx context.Context, fn func(ctx context.Context, k *link) error) error {
	deadline := time.Now().Add(c.retryTimeout)
	for attempt := 1; ; attempt++ {
		k, err := c.link(ctx, deadline)
		if err != nil {
			return err
		}
		err = fn(ctx, k)
		switch {
		case err == nil, errors.Is(err, io.EOF):
			k.timeouts.Store(0)
			return err
		case errors.Is(err, session.ErrTimeout) && ctx.Err() == nil:
			if k.timeouts.Add(1) >= maxTimeouts {
				c.invalidate(k, err)
			}
			return err
		case errors.Is(err, session.ErrProtocol):
			// The reader closes the connection too, but maybe only after
			// the caller has the error; close it now, so the next call
			// cannot pick up a connection that broke the protocol.
			c.invalidate(k, err)
			return err
		case goneStatus(err):
			c.invalidate(k, err)
		}
		if ctx.Err() != nil || !k.dead() || c.retryTimeout <= 0 || attempt > maxRetries ||
			!time.Now().Before(deadline) || c.closed.Load() {
			return err
		}
		c.log.Debug(ctx, "smb retry after lost connection", slog.Int(logx.KeyAttempt, attempt), slog.Any(logx.KeyErr, err))
	}
}

// goneStatus reports whether err says the server dropped the session or the
// tree, which a new connection repairs.
func goneStatus(err error) bool {
	var se *session.StatusError
	if !errors.As(err, &se) {
		return false
	}
	switch se.Status {
	case wire.StatusNetworkNameDeleted, wire.StatusUserSessionDeleted, wire.StatusNetworkSessionExpired:
		return true
	}
	return false
}

// keepAlive sends an ECHO on k when nothing has arrived from the server
// for a KeepAlive interval, and drops the connection when the ECHO fails
// or goes unanswered for the longer of an interval and CallTimeout, so a
// dead link is noticed before the next caller waits on it. The longer
// bound keeps a slow device (an ECHO not yet written when a short
// interval ends) from dropping a healthy link. Traffic counts as proof of life, so a long
// pipelined read does not queue an ECHO behind its READs. The caller
// holds c.mu.
func (c *core) keepAlive(k *link) {
	iv := c.keepAliveIv
	if iv <= 0 {
		return
	}
	sess := k.sess
	c.wg.Go(func() {
		t := time.NewTicker(iv)
		defer t.Stop()
		for {
			select {
			case <-t.C:
			case <-k.conn.Done():
				return
			case <-c.done:
				return
			}
			if time.Since(k.conn.LastReceive()) < iv {
				continue // the server answered recently: the link works
			}
			ctx, cancel := context.WithTimeout(context.Background(), max(iv, c.sessCfg.CallTimeout))
			err := sess.Echo(ctx)
			cancel()
			if err != nil {
				if !c.closed.Load() {
					c.invalidate(k, fmt.Errorf("keepalive: %w", err))
				}
				return
			}
		}
	})
}
