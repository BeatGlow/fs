package ctrl

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/errx"
	"github.com/BeatGlow/fs/internal/logx"
)

// TLSMode says how the control connection is secured.
type TLSMode int

// TLS modes.
const (
	// TLSNone never uses TLS.
	TLSNone TLSMode = iota

	// TLSPrefer upgrades with AUTH TLS when FEAT lists it, and stays in
	// plain text otherwise.
	TLSPrefer

	// TLSExplicit always sends AUTH TLS and fails when the server refuses.
	TLSExplicit

	// TLSImplicit starts TLS with the first byte (implicit FTPS).
	TLSImplicit
)

// Sentinel errors.
var (
	// ErrBroken matches errors after which the connection can't be used:
	// I/O failures, a 421 reply, a reply out of step with the commands.
	ErrBroken = errx.New("ftp: control connection lost", errx.ErrConnLost)

	// ErrInvalidArg matches command arguments with a CR, LF or NUL, which
	// would let a name inject a command.
	ErrInvalidArg = errors.New("ftp: argument contains CR, LF or NUL")

	// ErrAuth matches a refused login.
	ErrAuth = errx.New("ftp: login refused", fs.ErrAuth)

	// ErrNoTLS matches a server that refused AUTH TLS or PROT P when TLS
	// was required.
	ErrNoTLS = errors.New("ftp: server does not support TLS")

	// ErrHandshake matches a TLS handshake on the control connection that
	// failed, for example on a certificate for another name.
	ErrHandshake = errors.New("ftp: TLS handshake")
)

// ReplyError is a negative or unexpected reply to a command.
type ReplyError struct {
	// Cmd is the command verb, such as "RETR". Arguments are left out:
	// they may be secret (PASS).
	Cmd string

	// Code is the reply code.
	Code int

	// Msg is the reply text. It comes from the server and is not trusted.
	Msg string

	// broken is set when the reply also ended the connection.
	broken bool
}

// Error implements error.
func (e *ReplyError) Error() string {
	return fmt.Sprintf("ftp: %s: %d %q", e.Cmd, e.Code, clipString(e.Msg))
}

// Is makes a 421 reply match [ErrBroken] and a 530 reply match [ErrAuth],
// and each also its shared class in package fs.
func (e *ReplyError) Is(target error) bool {
	if e.broken && (target == ErrBroken || target == errx.ErrConnLost) {
		return true
	}
	switch target {
	case ErrBroken, errx.ErrConnLost:
		return e.Code == 421
	case ErrAuth, fs.ErrAuth:
		return e.Code == 530
	}
	return false
}

// maxKeptBuf is the largest command buffer kept between commands.
const maxKeptBuf = 4096

// Config describes how to reach and greet one server.
type Config struct {
	// Addr is host:port of the server.
	Addr string

	// Host is the host name of the URL, sent with HOST (RFC 7151) when the
	// server lists it.
	Host string

	// Dialer connects TCP sockets. Nil uses a [net.Dialer].
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

	// DialTimeout bounds the TCP connect, the TLS handshake and the
	// greeting.
	DialTimeout time.Duration

	// CallTimeout bounds each command and its reply.
	CallTimeout time.Duration

	// Mode selects TLS on the control connection.
	Mode TLSMode

	// TLS is the base TLS configuration, cloned for each connection. It
	// must be set for every Mode but [TLSNone].
	TLS *tls.Config

	// MaxLines bounds the lines of one reply.
	MaxLines int

	// Log receives protocol events.
	Log logx.Logger
}

// Conn is one control connection. It runs one command at a time and is not
// safe for concurrent use.
type Conn struct {
	cfg Config
	raw net.Conn
	nc  net.Conn // raw, or the TLS connection on top of it
	br  *bufio.Reader
	tls *tls.Config // this connection's TLS configuration; nil without TLS

	feat      Features
	protected bool // PROT P accepted: data connections use TLS
	utf8      bool
	broken    bool
	greeting  Reply
	wbuf      []byte        // command line being sent, kept to avoid allocating
	kill      func()        // moves the deadline to the past, for context.AfterFunc
	killed    chan struct{} // kill sends here once it is done, so disarm can wait for it

	// Created is when the connection was made.
	Created time.Time
}

// Dial connects, reads the greeting, secures the connection as cfg.Mode
// says and sends FEAT and HOST. The connection is then ready for Login.
func Dial(ctx context.Context, cfg Config) (*Conn, error) {
	if cfg.Mode != TLSNone && cfg.TLS == nil {
		return nil, errors.New("ftp: TLS mode without a TLS configuration")
	}
	dial := cfg.Dialer
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	dctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	raw, err := dial(dctx, "tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("ftp: dial: %w", err)
	}
	c := &Conn{cfg: cfg, raw: raw, nc: raw, Created: time.Now()}
	if cfg.Mode != TLSNone {
		c.tls = cfg.TLS.Clone()
		// One session cache per control connection: data connections
		// resume this connection's session, which servers that insist on
		// session reuse check (RFC 4217 §10, vsftpd require_ssl_reuse).
		c.tls.ClientSessionCache = keepSessions{tls.NewLRUClientSessionCache(4)}
	}
	if err := c.greet(dctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

func (c *Conn) greet(ctx context.Context) error {
	if c.cfg.Mode == TLSImplicit {
		if err := c.handshake(ctx); err != nil {
			return err
		}
	} else {
		c.br = bufio.NewReaderSize(c.raw, MaxLineLength)
	}
	// RFC 959 §5.4: 120 announces a delay; the 220 follows.
	for {
		r, err := c.Read(ctx)
		if err != nil {
			return err
		}
		if r.Code == 120 {
			continue
		}
		if r.Code != 220 {
			return &ReplyError{Cmd: "greeting", Code: r.Code, Msg: r.Msg()}
		}
		c.greeting = r
		break
	}
	if err := c.Feat(ctx); err != nil {
		return err
	}
	switch c.cfg.Mode {
	case TLSPrefer:
		if !c.feat.AuthTLS() {
			c.tls = nil
			break
		}
		// Some servers list AUTH TLS in FEAT and then refuse it (pure-ftpd
		// built with TLS but run without it). A refusal is the same as no
		// offer; a failed handshake is not.
		err := c.authTLS(ctx)
		var re *ReplyError
		if errors.Is(err, ErrNoTLS) && errors.As(err, &re) && !c.broken {
			c.cfg.Log.Debug(ctx, "ftp AUTH TLS refused; continuing without TLS", slog.Int("code", re.Code))
			c.tls = nil
			break
		}
		if err != nil {
			return err
		}
	case TLSExplicit:
		if err := c.authTLS(ctx); err != nil {
			return err
		}
	}
	if c.feat.Has("HOST") && c.cfg.Host != "" {
		r, err := c.Cmd(ctx, "HOST", c.cfg.Host)
		if err != nil {
			return err
		}
		// A server that lists HOST but refuses the name still works for
		// its default host; RFC 7151 §3.2 lets it answer 504.
		if r.Class() != 2 {
			c.cfg.Log.Debug(ctx, "ftp HOST refused", slog.Int("code", r.Code))
		}
	}
	return nil
}

// authTLS upgrades the connection with AUTH TLS (RFC 4217 §4).
func (c *Conn) authTLS(ctx context.Context) error {
	r, err := c.Cmd(ctx, "AUTH", "TLS")
	if err != nil {
		return err
	}
	if r.Code != 234 {
		return fmt.Errorf("%w: %w", ErrNoTLS, &ReplyError{Cmd: "AUTH", Code: r.Code, Msg: r.Msg()})
	}
	if c.br.Buffered() > 0 {
		// Anything after 234 in plain text could be injected.
		c.broken = true
		return fmt.Errorf("%w: data after the AUTH TLS reply", ErrBroken)
	}
	if err := c.handshake(ctx); err != nil {
		return err
	}
	// RFC 4217 §6: features may change after AUTH.
	return c.Feat(ctx)
}

func (c *Conn) handshake(ctx context.Context) error {
	tc := tls.Client(c.raw, c.tls)
	hctx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		c.broken = true
		if untrustedCert(err) {
			err = errx.Wrap(err, fs.ErrUntrusted)
		}
		return fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	c.nc = tc
	c.br = bufio.NewReaderSize(tc, MaxLineLength)
	return nil
}

// untrustedCert reports whether a handshake failed because the server's
// certificate was not accepted: verification by crypto/tls, or the same
// x509 errors from the trust provider and pins check. A reset connection or
// a protocol mismatch is not one.
func untrustedCert(err error) bool {
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return true
	}
	_, ok := errors.AsType[x509.CertificateInvalidError](err)
	return ok
}

// Feat sends FEAT and stores the result. A server without FEAT has no
// features.
func (c *Conn) Feat(ctx context.Context) error {
	r, err := c.Cmd(ctx, "FEAT")
	if err != nil {
		return err
	}
	c.feat = ParseFeatures(r)
	return nil
}

// Greeting returns the server's 220 reply. Its text is untrusted.
func (c *Conn) Greeting() Reply { return c.greeting }

// Features returns the server's features from the last FEAT.
func (c *Conn) Features() Features { return c.feat }

// Secure reports whether the control connection uses TLS.
func (c *Conn) Secure() bool { return c.nc != c.raw }

// Protected reports whether data connections must use TLS (PROT P).
func (c *Conn) Protected() bool { return c.protected }

// UTF8 reports whether OPTS UTF8 ON succeeded.
func (c *Conn) UTF8() bool { return c.utf8 }

// keepSessions is a session cache that ignores deletions. [crypto/tls]
// deletes the cached session when a handshake that offered it fails, and a
// data connection's handshake fails whenever the server refuses the
// transfer command before it answers the handshake (a missing file, an
// unknown MLSD). Without the session, every later data connection makes a
// full handshake, which servers that require session reuse refuse.
type keepSessions struct{ tls.ClientSessionCache }

// Put stores cs, but never deletes.
func (k keepSessions) Put(key string, cs *tls.ClientSessionState) {
	if cs != nil {
		k.ClientSessionCache.Put(key, cs)
	}
}

// TLSConfig returns the TLS configuration of this connection, for its data
// connections, or nil without TLS. Data connections share its session cache.
func (c *Conn) TLSConfig() *tls.Config { return c.tls }

// RemoteAddr is the server's address of the control connection.
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

// LocalAddr is the client's address of the control connection.
func (c *Conn) LocalAddr() net.Addr { return c.raw.LocalAddr() }

// Log returns the connection's logger.
func (c *Conn) Log() logx.Logger { return c.cfg.Log }

// Broken reports whether the connection is unusable.
func (c *Conn) Broken() bool { return c.broken }

// Login sends USER and PASS (RFC 959 §4.1.1). ACCT is not supported.
func (c *Conn) Login(ctx context.Context, user, pass string) error {
	return c.LoginFunc(ctx, user, func(context.Context) (string, error) { return pass, nil })
}

// LoginFunc is [Conn.Login] with a password that is produced only when the
// server asks for it. USER goes out first; pass runs only on a 331 reply
// (password required), and its error is returned as is, with nothing more
// sent. A server that answers 230 to USER never causes a call.
func (c *Conn) LoginFunc(ctx context.Context, user string, pass func(context.Context) (string, error)) error {
	r, err := c.Cmd(ctx, "USER", user)
	if err != nil {
		return err
	}
	sentPass := r.Code == 331
	if sentPass {
		pw, err := pass(ctx)
		if err != nil {
			return err
		}
		r, err = c.Cmd(ctx, "PASS", pw)
		if err != nil {
			return err
		}
	}
	switch r.Code {
	case 230, 202:
		return nil
	case 332:
		return fmt.Errorf("%w: the server asks for an account (ACCT), which is not supported", ErrAuth)
	}
	cmd := "PASS"
	if !sentPass {
		cmd = "USER"
	}
	return fmt.Errorf("%w: %w", ErrAuth, &ReplyError{Cmd: cmd, Code: r.Code, Msg: r.Msg()})
}

// SetupOptions says what Setup asks for.
type SetupOptions struct {
	// UTF8 sends OPTS UTF8 ON when FEAT lists UTF8.
	UTF8 bool

	// Facts are the MLST facts to select with OPTS MLST.
	Facts []string

	// RequireProt makes a refused PROT P an error even outside the
	// required TLS modes.
	RequireProt bool
}

// Setup prepares a logged-in connection for transfers: it repeats FEAT
// (some servers list features only after login), selects UTF-8 names and
// MLST facts, sets TYPE I and, on a TLS connection, PBSZ 0 and PROT P.
func (c *Conn) Setup(ctx context.Context, o SetupOptions) error {
	if err := c.Feat(ctx); err != nil {
		return err
	}
	if o.UTF8 {
		// RFC 2640 §3.2, tried whether or not FEAT lists UTF8: servers
		// that don't answer FEAT may still have it. A refusal leaves
		// names as raw bytes.
		r, err := c.Cmd(ctx, "OPTS", "UTF8 ON")
		if err != nil {
			return err
		}
		c.utf8 = r.Class() == 2
	}
	if len(o.Facts) > 0 && c.feat.Has("MLST") {
		// RFC 3659 §7.9. The reply does not matter: the facts are read
		// from what the server sends.
		if _, err := c.Cmd(ctx, "OPTS", "MLST "+strings.Join(o.Facts, ";")+";"); err != nil {
			return err
		}
	}
	if err := c.expect(ctx, 2, "TYPE", "I"); err != nil {
		return err
	}
	if !c.Secure() {
		return nil
	}
	// RFC 4217 §9: PBSZ 0 must precede PROT.
	if err := c.expect(ctx, 2, "PBSZ", "0"); err != nil {
		return fmt.Errorf("%w: %w", ErrNoTLS, err)
	}
	if err := c.expect(ctx, 2, "PROT", "P"); err != nil {
		// Clear data under a TLS control connection is not offered.
		return fmt.Errorf("%w: %w", ErrNoTLS, err)
	}
	c.protected = true
	return nil
}

// expect sends a command and checks that the reply is of class class.
func (c *Conn) expect(ctx context.Context, class int, cmd string, args ...string) error {
	r, err := c.Cmd(ctx, cmd, args...)
	if err != nil {
		return err
	}
	if r.Class() != class {
		return &ReplyError{Cmd: cmd, Code: r.Code, Msg: r.Msg()}
	}
	return nil
}

// Cmd sends one command and reads its reply. Arguments are joined with
// spaces. A reply code is not an error, except 421, which breaks the
// connection.
func (c *Conn) Cmd(ctx context.Context, cmd string, args ...string) (Reply, error) {
	b, err := c.prepare(ctx, cmd, args)
	if err != nil {
		return Reply{}, err
	}
	// One watcher covers the write and the read; each gets its own
	// deadline.
	stop := c.watch(ctx)
	c.setDeadline(ctx)
	_, err = c.nc.Write(b)
	if err = c.ioErr(ctx, nil, err); err != nil {
		c.disarm(stop)
		return Reply{}, err
	}
	c.setDeadline(ctx)
	return c.finishRead(ctx, stop)
}

// Send writes one command without reading the reply.
func (c *Conn) Send(ctx context.Context, cmd string, args ...string) error {
	b, err := c.prepare(ctx, cmd, args)
	if err != nil {
		return err
	}
	stop := c.watch(ctx)
	c.setDeadline(ctx)
	_, err = c.nc.Write(b)
	return c.ioErr(ctx, stop, err)
}

// prepare checks the connection and the command and builds the line to
// send. The line lives in a buffer kept between commands, which the
// one-command-at-a-time rule makes safe; it is valid until the next call.
func (c *Conn) prepare(ctx context.Context, cmd string, args []string) ([]byte, error) {
	if c.broken {
		return nil, ErrBroken
	}
	if err := ValidArg(cmd); err != nil {
		return nil, err
	}
	for _, a := range args {
		if err := ValidArg(a); err != nil {
			return nil, err
		}
	}
	if c.cfg.Log.Enabled(ctx, slog.LevelDebug) && cmd != "PASS" {
		c.cfg.Log.Debug(ctx, "ftp command", slog.String("cmd", cmd))
	}
	b := c.wbuf[:0]
	b = append(b, cmd...)
	for _, a := range args {
		b = append(b, ' ')
		b = append(b, a...)
	}
	b = append(b, '\r', '\n')
	if cap(b) <= maxKeptBuf {
		c.wbuf = b
	} else {
		c.wbuf = nil
	}
	return b, nil
}

// Read reads one reply.
func (c *Conn) Read(ctx context.Context) (Reply, error) {
	if c.broken {
		return Reply{}, ErrBroken
	}
	stop := c.watch(ctx)
	c.setDeadline(ctx)
	return c.finishRead(ctx, stop)
}

// finishRead reads a reply under the deadline and watcher already set.
func (c *Conn) finishRead(ctx context.Context, stop func() bool) (Reply, error) {
	r, err := ReadReply(c.br, c.cfg.MaxLines)
	if err = c.ioErr(ctx, stop, err); err != nil {
		return Reply{}, err
	}
	if r.Code == 421 || fatal(r) {
		c.broken = true
		return r, &ReplyError{Cmd: "reply", Code: r.Code, Msg: r.Msg(), broken: true}
	}
	return r, nil
}

// fatal reports a vsftpd fatal error ("500 OOPS: ..."), after which the
// server closes the connection.
func fatal(r Reply) bool {
	return r.Code == 500 && strings.HasPrefix(r.Msg(), "OOPS:")
}

// setDeadline sets the deadline for one exchange: CallTimeout, or ctx's
// deadline if sooner. A ctx that has already ended moves it to the past, in
// case the watcher fired before this call.
func (c *Conn) setDeadline(ctx context.Context) {
	dl := time.Now().Add(c.cfg.CallTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	_ = c.nc.SetDeadline(dl)
	if ctx.Done() != nil && ctx.Err() != nil {
		_ = c.raw.SetDeadline(time.Unix(1, 0))
	}
}

// watch moves the deadline to the past when ctx ends, which unblocks the
// read or write. The returned function disarms; it is nil when ctx can
// never end, which needs no watcher.
func (c *Conn) watch(ctx context.Context) func() bool {
	if ctx.Done() == nil {
		return nil
	}
	if c.kill == nil {
		// One watcher runs at a time and each started one is waited for
		// by disarm, so a single buffered slot never blocks kill.
		c.killed = make(chan struct{}, 1)
		c.kill = func() {
			_ = c.raw.SetDeadline(time.Unix(1, 0))
			c.killed <- struct{}{}
		}
	}
	return context.AfterFunc(ctx, c.kill)
}

// disarm stops a watcher from watch. When its function has already
// started, disarm waits for it, so it cannot move the deadline of the
// next command to the past.
func (c *Conn) disarm(stop func() bool) {
	if stop != nil && !stop() {
		<-c.killed
	}
}

// ioErr disarms and turns an I/O error into one that matches [ErrBroken],
// and ctx's error if ctx ended.
func (c *Conn) ioErr(ctx context.Context, stop func() bool, err error) error {
	c.disarm(stop)
	if err == nil {
		return nil
	}
	c.broken = true
	if cerr := ctx.Err(); cerr != nil {
		return fmt.Errorf("%w: %w", ErrBroken, cerr)
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return fmt.Errorf("%w: %w", ErrBroken, context.DeadlineExceeded)
	}
	return fmt.Errorf("%w: %w", ErrBroken, err)
}

// Quit sends QUIT and closes the connection, waiting at most d for the
// reply.
func (c *Conn) Quit(d time.Duration) error {
	if !c.broken {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		_, _ = c.Cmd(ctx, "QUIT")
		cancel()
	}
	return c.Close()
}

// Close closes the connection without QUIT.
func (c *Conn) Close() error {
	c.broken = true
	return c.nc.Close()
}

// Interrupt closes the socket under the connection. Unlike the other
// methods it may be called from any goroutine: the owner's next read or
// write fails, and the owner then sees the connection as broken.
func (c *Conn) Interrupt() { _ = c.raw.Close() }

// MarkBroken records that the connection must not be reused, for example
// after a transfer was cut short.
func (c *Conn) MarkBroken() { c.broken = true }

// ValidArg checks that s can go on the control connection: no CR, LF or
// NUL, which would end the command early (RFC 959 §4.1.3).
func ValidArg(s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return ErrInvalidArg
	}
	return nil
}

func clipString(s string) string {
	const n = 128
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
