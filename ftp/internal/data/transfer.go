package data

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/portrange"
)

// PassivePolicy chooses the data host for a PASV reply whose address is
// not the control connection's peer.
type PassivePolicy int

// Passive address policies.
const (
	// PassiveControl dials the control peer's address instead of the
	// reported one. It is the default: servers behind NAT report their
	// private address.
	PassiveControl PassivePolicy = iota

	// PassiveServer dials the reported address. It needs AllowForeign
	// when that address is not the control peer's.
	PassiveServer
)

// setupGrace is how long the reply is still awaited after the data
// connection failed.
const setupGrace = 2 * time.Second

// Sentinel errors.
var (
	// ErrForeign matches a data address that is not the control peer's
	// when foreign addresses are not allowed (RFC 2577 §3, bounce
	// protection).
	ErrForeign = errors.New("ftp: data connection address is not the server's")

	// ErrTruncated matches a transfer whose data connection ended without
	// a 226 reply, or with fewer bytes than expected.
	ErrTruncated = errors.New("ftp: transfer cut short")

	// ErrDial matches a data connection that could not be made. Another
	// try on a fresh control connection may work.
	ErrDial = errors.New("ftp: data connection failed")

	// ErrReuse matches a refused TLS handshake on a data connection, which
	// usually means the server insists on TLS session reuse.
	ErrReuse = errors.New("ftp: data connection TLS failed; the server may require TLS session reuse, try tlsmax=1.2")
)

// Config says how to make data connections.
type Config struct {
	// Dialer connects TCP sockets. Nil uses a [net.Dialer].
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

	// Timeout bounds opening one data connection (passive reply, connect,
	// TLS) and each read from it.
	Timeout time.Duration

	// DisableEPSV skips EPSV and goes straight to PASV.
	DisableEPSV bool

	// Policy chooses the address for PASV replies.
	Policy PassivePolicy

	// AllowForeign permits data addresses other than the control peer's.
	AllowForeign bool

	// Active uses PORT or EPRT: the client listens and the server
	// connects to it.
	Active bool

	// Ports are the local ports to listen on in active mode. Empty lets
	// the system choose.
	Ports []portrange.Range

	// ActiveAddr is the address announced in PORT or EPRT. The zero value
	// announces the control connection's local address.
	ActiveAddr netip.Addr

	// Log receives protocol events.
	Log logx.Logger
}

// State is what one control connection has learned about the server's data
// commands. The zero value assumes everything works.
type State struct {
	// NoEPSV records that EPSV failed, so PASV is used.
	NoEPSV bool

	// EPSVRefused records that EPSV failed with a 5yz reply: the server
	// does not implement it, as opposed to a transient failure.
	EPSVRefused bool

	// NoREST records that REST was refused.
	NoREST bool
}

// Request is one data transfer.
type Request struct {
	// Cmd is the transfer command, such as "RETR", "MLSD" or "LIST".
	Cmd string

	// Arg is its argument, or "".
	Arg string

	// Offset is sent with REST before Cmd when it is not 0.
	Offset int64
}

// Transfer is a running data transfer. It is not safe for concurrent use.
type Transfer struct {
	c       *ctrl.Conn
	dc      net.Conn
	timeout time.Duration
	done    bool // final reply read
	eof     bool // data connection at end
	err     error
	n       int64

	// The watcher that ends a blocked read when the caller's ctx ends. It stays
	// registered while [Transfer.Read] gets the same ctx, so a transfer costs one
	// registration, not one per read.
	watching <-chan struct{} // Done channel of the watched ctx
	stop     func() bool
	fired    chan struct{} // closed when the watcher's function has run
}

// Open starts the transfer r on c. When it returns without error the server
// has accepted the command and the data connection is open; read it with
// Read and end it with Close. On error c may be broken; check c.Broken.
func Open(ctx context.Context, c *ctrl.Conn, cfg *Config, st *State, r Request) (*Transfer, error) {
	if cfg.Active {
		return openActive(ctx, c, cfg, st, r)
	}
	return openPassive(ctx, c, cfg, st, r)
}

func openPassive(ctx context.Context, c *ctrl.Conn, cfg *Config, st *State, r Request) (*Transfer, error) {
	ap, err := passiveAddr(ctx, c, cfg, st)
	if err != nil {
		return nil, err
	}
	dial := cfg.Dialer
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	dctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	dc, err := dial(dctx, "tcp", ap.String())
	if err != nil {
		// The server waits for a connection that never comes; the next
		// command gets 425 or nothing. Do not reuse the connection.
		c.MarkBroken()
		return nil, fmt.Errorf("%w: %w", ErrDial, err)
	}
	return start(ctx, c, cfg, st, r, dc, nil)
}

func openActive(ctx context.Context, c *ctrl.Conn, cfg *Config, st *State, r Request) (*Transfer, error) {
	local := addrOf(c.LocalAddr())
	ln, err := portrange.Listen(ctx, local.Addr(), cfg.Ports)
	if err != nil {
		return nil, fmt.Errorf("ftp: active mode: %w", err)
	}
	defer func() { _ = ln.Close() }()
	lap := addrOf(ln.Addr())
	announce := netip.AddrPortFrom(local.Addr(), lap.Port())
	if cfg.ActiveAddr.IsValid() {
		announce = netip.AddrPortFrom(cfg.ActiveAddr, lap.Port())
	}
	cmd, arg := "PORT", ""
	if a := announce.Addr(); a.Is4() || a.Is4In6() {
		arg = FormatPORT(announce)
	} else {
		cmd, arg = "EPRT", FormatEPRT(announce)
	}
	rep, err := c.Cmd(ctx, cmd, arg)
	if err != nil {
		return nil, err
	}
	if rep.Class() != 2 {
		return nil, &ctrl.ReplyError{Cmd: cmd, Code: rep.Code, Msg: rep.Msg()}
	}
	peer := addrOf(c.RemoteAddr()).Addr().Unmap()
	accept := func(ctx context.Context) (net.Conn, error) {
		return acceptFrom(ctx, ln, peer, cfg.Timeout)
	}
	return start(ctx, c, cfg, st, r, nil, accept)
}

// acceptFrom accepts the first connection that comes from peer. Others are
// closed: only the server may connect (RFC 2577 §3).
func acceptFrom(ctx context.Context, ln net.Listener, peer netip.Addr, d time.Duration) (net.Conn, error) {
	tl, ok := ln.(*net.TCPListener)
	if ok {
		dl := time.Now().Add(d)
		if cd, has := ctx.Deadline(); has && cd.Before(dl) {
			dl = cd
		}
		_ = tl.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() {
		if tl != nil {
			_ = tl.SetDeadline(time.Unix(1, 0))
		}
	})
	defer stop()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
			return nil, fmt.Errorf("%w: active mode: no connection from the server: %w", ErrDial, err)
		}
		if addrOf(nc.RemoteAddr()).Addr().Unmap() == peer {
			return nc, nil
		}
		_ = nc.Close()
	}
}

// passiveAddr asks for a passive data address with EPSV, falling back to
// PASV, and checks it.
func passiveAddr(ctx context.Context, c *ctrl.Conn, cfg *Config, st *State) (netip.AddrPort, error) {
	peer := addrOf(c.RemoteAddr())
	if !cfg.DisableEPSV && !st.NoEPSV {
		rep, err := c.Cmd(ctx, "EPSV")
		if err != nil {
			return netip.AddrPort{}, err
		}
		if rep.Code == 229 {
			port, err := ParseEPSV(rep.Msg())
			if err == nil {
				return netip.AddrPortFrom(peer.Addr(), port), nil
			}
			cfg.Log.Debug(ctx, "ftp EPSV reply unreadable, trying PASV")
		}
		st.NoEPSV = true
		st.EPSVRefused = rep.Class() == 5
	}
	if !peer.Addr().Unmap().Is4() {
		return netip.AddrPort{}, errors.New("ftp: EPSV failed and PASV works only over IPv4")
	}
	rep, err := c.Cmd(ctx, "PASV")
	if err != nil {
		return netip.AddrPort{}, err
	}
	if rep.Code != 227 {
		return netip.AddrPort{}, &ctrl.ReplyError{Cmd: "PASV", Code: rep.Code, Msg: rep.Msg()}
	}
	ap, err := ParsePASV(rep.Msg())
	if err != nil {
		return netip.AddrPort{}, err
	}
	return checkPASV(ap, peer.Addr().Unmap(), cfg)
}

// checkPASV applies the address policy to a PASV address.
func checkPASV(ap netip.AddrPort, peer netip.Addr, cfg *Config) (netip.AddrPort, error) {
	got := ap.Addr()
	if got == peer {
		return ap, nil
	}
	if cfg.Policy == PassiveControl {
		// RFC 2577 §3 and NAT: a private, loopback or unspecified address
		// is the server's view of itself; a public one may be a bounce.
		// Either way the control peer is the safe choice.
		return netip.AddrPortFrom(peer, ap.Port()), nil
	}
	if !cfg.AllowForeign {
		return netip.AddrPort{}, fmt.Errorf("%w: %s", ErrForeign, got)
	}
	return ap, nil
}

// start sends REST and the command and sets up the data connection, either
// dc (passive) or one from accept (active), with TLS when the control
// connection has PROT P.
func start(ctx context.Context, c *ctrl.Conn, cfg *Config, st *State, r Request, dc net.Conn,
	accept func(context.Context) (net.Conn, error),
) (t *Transfer, err error) {
	defer func() {
		if err != nil && dc != nil {
			_ = dc.Close()
		}
	}()
	if r.Offset > 0 {
		rep, err := c.Cmd(ctx, "REST", strconv.FormatInt(r.Offset, 10))
		if err != nil {
			return nil, err
		}
		if rep.Code != 350 {
			if rep.Code >= 500 {
				st.NoREST = true
			}
			if dc != nil {
				// The passive connection is open with no transfer on it.
				c.MarkBroken()
			}
			return nil, &ctrl.ReplyError{Cmd: "REST", Code: rep.Code, Msg: rep.Msg()}
		}
	}
	if r.Arg != "" {
		err = c.Send(ctx, r.Cmd, r.Arg)
	} else {
		err = c.Send(ctx, r.Cmd)
	}
	if err != nil {
		return nil, err
	}

	// The data connection is set up while the preliminary reply is read:
	// servers send 150 before or after they connect (active mode) and
	// before or after the TLS handshake.
	hctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	type setup struct {
		conn    net.Conn
		resumed bool
		err     error
	}
	ready := make(chan setup, 1)
	// A failed setup ends the wait for the reply after setupGrace: some
	// servers send nothing until the data connection works, and others
	// refuse the command and close the data connection at about the same
	// time, so the refusal may come just after the failure it explains.
	rctx, rcancel := context.WithCancel(ctx)
	defer rcancel()
	go func() {
		conn := dc
		if accept != nil {
			var err error
			if conn, err = accept(hctx); err != nil {
				go awaitGrace(rctx, rcancel, min(setupGrace, cfg.Timeout))
				ready <- setup{err: err}
				return
			}
		}
		if !c.Protected() {
			ready <- setup{conn: conn}
			return
		}
		tc := tls.Client(conn, c.TLSConfig())
		if err := tc.HandshakeContext(hctx); err != nil {
			_ = conn.Close()
			go awaitGrace(rctx, rcancel, min(setupGrace, cfg.Timeout))
			ready <- setup{err: fmt.Errorf("%w: %w", ErrReuse, err)}
			return
		}
		ready <- setup{conn: tc, resumed: tc.ConnectionState().DidResume}
	}()
	rep, rerr := c.Read(rctx)
	if rerr == nil && rep.Class() != 1 && rep.Class() != 2 {
		rerr = &ctrl.ReplyError{Cmd: r.Cmd, Code: rep.Code, Msg: rep.Msg()}
	}
	if rerr != nil {
		var refusal *ctrl.ReplyError
		if !errors.As(rerr, &refusal) && rctx.Err() != nil && ctx.Err() == nil {
			// The setup failed and no reply came; its error says more. A
			// refusal is handled below: the control connection is in step.
			su := <-ready
			c.MarkBroken()
			dc = nil
			return nil, su.err
		}
		cancel() // ends an accept or handshake in progress
		if su := <-ready; su.conn != nil {
			_ = su.conn.Close()
		}
		return nil, rerr
	}
	su := <-ready
	if su.err != nil {
		// The server is waiting on a data connection that failed.
		c.MarkBroken()
		dc = nil // closed by the setup
		return nil, su.err
	}
	if c.Protected() && !su.resumed {
		cfg.Log.Debug(ctx, "ftp data connection did not resume the TLS session")
	}
	t = &Transfer{c: c, timeout: cfg.Timeout, done: rep.Class() == 2}
	dc = su.conn
	t.dc = dc
	return t, nil
}

// awaitGrace cancels the reply wait after d, unless it ends first.
func awaitGrace(ctx context.Context, cancel context.CancelFunc, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		cancel()
	case <-ctx.Done():
	}
}

// Read reads data. At the end of the data it reads the final reply and
// returns [io.EOF] if the server reports success, or an error matching
// ErrTruncated if not.
func (t *Transfer) Read(ctx context.Context, p []byte) (int, error) {
	if t.err != nil {
		return 0, t.err
	}
	if t.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	dl := time.Now().Add(t.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	t.watch(ctx)
	_ = t.dc.SetReadDeadline(dl)
	if ctx.Done() != nil && ctx.Err() != nil {
		// ctx ended before the deadline was set, possibly after the
		// watcher ran.
		_ = t.dc.SetReadDeadline(time.Unix(1, 0))
	}
	n, err := t.dc.Read(p)
	t.n += int64(n)
	switch {
	case err == nil:
		return n, nil
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		// A TLS server may close without close_notify; the reply decides.
		t.unwatch()
		t.eof = true
		if ferr := t.finish(ctx); ferr != nil {
			t.err = ferr
			return n, ferr
		}
		if n > 0 {
			return n, nil
		}
		return 0, io.EOF
	}
	// Mid-transfer failure: the control connection is out of step.
	t.unwatch()
	t.c.MarkBroken()
	_ = t.dc.Close()
	if cerr := ctxErr(ctx); cerr != nil {
		err = cerr
	}
	t.err = fmt.Errorf("ftp: data connection: %w", err)
	return n, t.err
}

// watch makes the end of ctx unblock a read of the data connection. It
// keeps the registration while ctx has the same [Transfer.Done] channel.
func (t *Transfer) watch(ctx context.Context) {
	done := ctx.Done()
	if done == t.watching {
		return
	}
	t.unwatch()
	if done == nil {
		return
	}
	fired := make(chan struct{})
	dc := t.dc
	t.watching, t.fired = done, fired
	t.stop = context.AfterFunc(ctx, func() {
		_ = dc.SetReadDeadline(time.Unix(1, 0))
		close(fired)
	})
}

// unwatch removes the watcher. If its function already started, unwatch
// waits for it, so it cannot move a deadline set afterwards.
func (t *Transfer) unwatch() {
	if t.stop == nil {
		return
	}
	if !t.stop() {
		<-t.fired
	}
	t.watching, t.stop, t.fired = nil, nil, nil
}

// finish reads the final reply after the data ended.
func (t *Transfer) finish(ctx context.Context) error {
	_ = t.dc.Close()
	if t.done {
		return nil
	}
	t.done = true
	rep, err := t.c.Read(ctx)
	if err != nil {
		return err
	}
	if rep.Class() != 2 {
		return fmt.Errorf("%w: %w", ErrTruncated, &ctrl.ReplyError{Cmd: "transfer", Code: rep.Code, Msg: rep.Msg()})
	}
	return nil
}

// N returns the bytes read so far.
func (t *Transfer) N() int64 { return t.n }

// Done reports whether the transfer ended and its final reply was read, so
// the control connection is ready for the next command.
func (t *Transfer) Done() bool { return t.eof && t.done && t.err == nil }

// abortWait bounds how long Close waits for the server to settle after an
// abort.
const abortWait = 3 * time.Second

// Close ends the transfer. A transfer that did not reach its end is
// aborted: the data connection is closed and ABOR sent, then a NOOP, and
// replies are read until the NOOP's. If the server does not settle within a
// few seconds the control connection is marked broken. Close reports
// whether the control connection can be used again.
func (t *Transfer) Close() bool {
	t.unwatch()
	if t.Done() {
		return true
	}
	if t.eof && !t.done || t.err != nil || t.c.Broken() {
		_ = t.dc.Close()
		t.c.MarkBroken()
		return false
	}
	_ = t.dc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), abortWait)
	defer cancel()
	if err := t.c.Send(ctx, "ABOR"); err != nil {
		return false
	}
	// The transfer's 426, 451 or 226 and ABOR's 225 or 226 follow, in an
	// order RFC 959 §4.1.3 leaves to the server, and some servers send only
	// one. NOOP marks the end, but only once the server has answered:
	// pure-ftpd drops a command that arrives while it is aborting.
	if _, err := t.c.Read(ctx); err != nil {
		return false
	}
	if err := t.c.Send(ctx, "NOOP"); err != nil {
		return false
	}
	for range 5 {
		rep, err := t.c.Read(ctx)
		if err != nil {
			return false
		}
		if rep.Code == 200 {
			t.done, t.eof = true, true
			return true
		}
	}
	t.c.MarkBroken()
	t.c.Log().Debug(ctx, "ftp server did not settle after ABOR", slog.Int64("bytes", t.n))
	return false
}

// addrOf returns the address of a TCP [net.Addr], or the zero value.
func addrOf(a net.Addr) netip.AddrPort {
	if ta, ok := a.(*net.TCPAddr); ok {
		return ta.AddrPort()
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

// ctxErr returns ctx's error, or DeadlineExceeded when its deadline has
// passed: a socket deadline set from it can fire a moment before ctx
// reports it.
func ctxErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return context.DeadlineExceeded
	}
	return nil
}
