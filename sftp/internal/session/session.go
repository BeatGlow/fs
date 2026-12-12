package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs/internal/errx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/sftp/internal/client"
)

const (
	backoffStart = 100 * time.Millisecond
	backoffMax   = 2 * time.Second

	// subsystemRequest is the payload of the "subsystem" channel request
	// for "sftp": one SSH string.
	subsystemRequest = "\x00\x00\x00\x04sftp"
)

// Conn is one live SFTP connection.
type Conn struct {
	// Client is the SFTP client on the connection.
	Client *client.Client

	// Info is what the server announced.
	Info *client.Info

	// Gen is the generation: 1 for the first connection, growing with each
	// reconnect.
	Gen uint64

	sc *ssh.Client

	// hostKey is the marshalled host key the server presented.
	hostKey []byte
}

// Dead reports whether the connection has failed or been closed.
func (c *Conn) Dead() bool {
	select {
	case <-c.Client.Done():
		return true
	default:
		return false
	}
}

// Close closes the connection and waits for the client's reader goroutine.
func (c *Conn) Close() error { return c.Client.Close() }

// chanConn closes the SSH connection together with its one channel.
type chanConn struct {
	ssh.Channel
	sc *ssh.Client
}

// Close closes the SSH connection first. Closing the channel first would
// wait for the transport's write lock, which a server that has stopped
// reading holds forever.
func (c chanConn) Close() error {
	// Closing the connection ends the channel, so both reporting that the
	// connection is already closed is not a failure.
	benign := func(err error) bool {
		return err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
	}
	err := c.sc.Close()
	if cerr := c.Channel.Close(); benign(err) && !benign(cerr) {
		err = cerr
	}
	if benign(err) {
		return nil
	}
	return err
}

// Session owns the connection of one file system.
type Session struct {
	cfg Config
	log logx.Logger

	sem  chan struct{} // serializes dialing, ctx-aware
	done chan struct{} // closed by Close
	wg   sync.WaitGroup

	// life ends when Close is called. A connection attempt that is under
	// way, such as a redial, stops with it.
	life     context.Context
	stopLife context.CancelFunc

	// noKI is set once a server has shown that it breaks the
	// keyboard-interactive exchange; see connect.
	noKI atomic.Bool

	mu     sync.Mutex
	cur    *Conn
	gen    uint64
	closed bool

	// pin is the host key accepted when the session first connected. Later
	// connections accept that key and no other.
	pin []byte
}

// Dial connects once. It does not retry: a wrong address, key or password
// fails at once with the cause.
func Dial(ctx context.Context, cfg Config) (*Session, error) {
	if cfg.User == "" {
		return nil, errors.New("sftp: no user name")
	}
	if cfg.Addr == "" {
		return nil, errors.New("sftp: no server address")
	}
	cfg.Client.Logger = cfg.Logger
	s := &Session{cfg: cfg, log: cfg.Logger, sem: make(chan struct{}, 1), done: make(chan struct{})}
	s.life, s.stopLife = context.WithCancel(context.Background())
	c, err := s.connect(ctx)
	if err != nil {
		s.stopLife()
		return nil, err
	}
	s.pin = c.hostKey
	s.gen = 1
	c.Gen = 1
	s.cur = c
	s.keepAlive(c)
	return s, nil
}

// Conn returns the live connection, dialing again if the last one died.
func (s *Session) Conn(ctx context.Context) (*Conn, error) {
	if c, err := s.live(); c != nil || err != nil {
		return c, err
	}
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, ErrClosed
	}
	defer func() { <-s.sem }()
	if c, err := s.live(); c != nil || err != nil {
		return c, err
	}
	return s.redial(ctx)
}

// Current returns the live connection without dialing, or nil.
func (s *Session) Current() *Conn {
	c, _ := s.live()
	return c
}

func (s *Session) live() (*Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if s.cur != nil && !s.cur.Dead() {
		return s.cur, nil
	}
	return nil, nil
}

// Invalidate closes c, so the next [Session.Conn] dials again.
func (s *Session) Invalidate(c *Conn) {
	s.log.Debug(context.Background(), "sftp connection dropped", slog.Uint64("gen", c.Gen))
	_ = c.Close()
}

// Close closes the connection and stops the keepalive goroutines. It is safe
// to call more than once.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.done)
	s.stopLife()
	cur := s.cur
	s.mu.Unlock()
	var err error
	if cur != nil {
		err = cur.Close()
	}
	s.wg.Wait()
	return err
}

// notify tells Config.OnConn about ev.
func (s *Session) notify(ev ConnEvent, err error) {
	if s.cfg.OnConn != nil {
		s.cfg.OnConn(ev, err)
	}
}

// redial replaces the dead connection and reports the outcome to
// Config.OnConn. It says nothing when ctx ended or the session was closed:
// those say nothing about the server.
func (s *Session) redial(ctx context.Context) (*Conn, error) {
	if s.cfg.RetryTimeout > 0 {
		s.mu.Lock()
		cur := s.cur
		s.mu.Unlock()
		var cause error
		if cur != nil {
			cause = cur.Client.Err()
		}
		s.notify(ConnReconnecting, cause)
	}
	c, err := s.redialLoop(ctx)
	switch {
	case err == nil:
		s.notify(ConnReconnected, nil)
	case errors.Is(err, ErrClosed) || ctx.Err() != nil:
	default:
		s.notify(ConnGaveUp, err)
	}
	return c, err
}

func (s *Session) redialLoop(ctx context.Context) (*Conn, error) {
	if s.cfg.RetryTimeout <= 0 {
		s.mu.Lock()
		cur := s.cur
		s.mu.Unlock()
		var cause error
		if cur != nil {
			cause = cur.Client.Err()
		}
		return nil, errx.Wrap(fmt.Errorf("sftp: connection lost and reconnecting is disabled: %w", cause), errx.ErrConnLost)
	}
	start := time.Now()
	backoff := backoffStart
	for attempt := 1; ; attempt++ {
		c, err := s.connect(ctx)
		if err != nil {
			select {
			case <-s.done:
				return nil, ErrClosed
			default:
			}
		}
		if err == nil {
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				_ = c.Close()
				return nil, ErrClosed
			}
			s.gen++
			c.Gen = s.gen
			s.cur = c
			s.mu.Unlock()
			s.keepAlive(c)
			s.log.Debug(ctx, "sftp reconnected", slog.Int(logx.KeyAttempt, attempt), slog.Uint64("gen", c.Gen))
			return c, nil
		}
		if cerr := ctx.Err(); cerr != nil {
			// The caller gave up; that is the cause, not the refused dial.
			return nil, fmt.Errorf("sftp: reconnect: %w: %w", cerr, err)
		}
		if permanent(err) || time.Since(start)+backoff > s.cfg.RetryTimeout {
			return nil, fmt.Errorf("sftp: reconnect: %w", err)
		}
		s.log.Debug(ctx, "sftp reconnect failed", slog.Int(logx.KeyAttempt, attempt), slog.Any(logx.KeyErr, err))
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, fmt.Errorf("sftp: reconnect: %w", ctx.Err())
		case <-s.done:
			t.Stop()
			return nil, ErrClosed
		}
		backoff = min(backoff*2, backoffMax)
	}
}

// permanent reports whether retrying cannot help.
func permanent(err error) bool {
	return errors.Is(err, ErrHostKey) || errors.Is(err, ErrAuth) || errors.Is(err, client.ErrVersion)
}

// connect makes one connection: TCP, SSH, subsystem, SFTP handshake.
//
// Some servers (OpenSSH without PAM) advertise keyboard-interactive and then
// answer failure to its first request, which x/crypto/ssh reports as a
// protocol error that ends the whole login. When that happens, connect tries
// once more without that method, and remembers to leave it out.
func (s *Session) connect(ctx context.Context) (*Conn, error) {
	c, err := s.connectOnce(ctx, !s.noKI.Load())
	if err != nil && !s.noKI.Load() && strings.Contains(err.Error(), "unexpected message type 51 (expected 60)") {
		s.noKI.Store(true)
		s.log.Debug(ctx, "sftp retrying without keyboard-interactive")
		return s.connectOnce(ctx, false)
	}
	return c, err
}

func (s *Session) connectOnce(ctx context.Context, interactive bool) (*Conn, error) {
	cfg := &s.cfg
	ctx, cancel := context.WithTimeout(ctx, cfg.dialTimeout())
	defer cancel()
	// Close of the session ends the attempt too.
	defer context.AfterFunc(s.life, cancel)()

	hk, algs, err := cfg.hostKey(ctx)
	if err != nil {
		return nil, err
	}
	a := &auth{cfg: cfg, ctx: ctx}
	defer a.close()
	methods := a.methods(interactive)
	if len(methods) == 0 {
		if extra := a.skippedText(); extra != "" {
			return nil, fmt.Errorf("%w: no authentication method (%s)", ErrAuth, extra)
		}
		return nil, fmt.Errorf("%w: no authentication method (no password, identity file or agent)", ErrAuth)
	}
	s.mu.Lock()
	pin := s.pin
	s.mu.Unlock()
	// want is the key this connection must show: the session's pin, or else
	// the key the first exchange of this connection was accepted with. A key
	// exchange later in the connection must show the same key and never asks
	// the trust provider again.
	var (
		keyMu sync.Mutex
		want  = pin
	)
	sshCfg := &ssh.ClientConfig{
		User: cfg.User,
		Auth: methods,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			keyMu.Lock()
			defer keyMu.Unlock()
			if want != nil {
				// A reconnect accepts the key of the first connection and
				// nothing else, and asks no one.
				if bytes.Equal(want, key.Marshal()) {
					if cfg.revoked(key) {
						return &HostKeyError{Host: hostname, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), Revoked: true}
					}
					return nil
				}
				return pinnedErr(hostname, want, key)
			}
			if err := hk(hostname, remote, key); err != nil {
				return err
			}
			want = key.Marshal()
			return nil
		},
		HostKeyAlgorithms: algs,
		Timeout:           cfg.dialTimeout(),
	}
	if pin != nil {
		// Offer only the algorithm of the pinned key, so a server with
		// several keys shows the one we know.
		if pk, err := ssh.ParsePublicKey(pin); err == nil {
			sshCfg.HostKeyAlgorithms = pinnedAlgorithms(pk)
		}
	}

	dial := cfg.Dialer
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	target := cfg.Addr
	if cfg.DialAddr != "" {
		target = cfg.DialAddr
	}
	nc, err := dial(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("sftp: dial %s: %w", target, err)
	}
	// ctx ends every step that follows by closing the socket: the handshake,
	// opening the channel, the subsystem request and the version exchange.
	// A server that stops answering at any of them cannot hold the caller.
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	sconn, chans, reqs, err := ssh.NewClientConn(nc, cfg.Addr, sshCfg)
	if err != nil {
		stop()
		_ = nc.Close()
		return nil, s.handshakeErr(ctx, err, a)
	}
	a.settle(true)
	sc := ssh.NewClient(sconn, chans, reqs)
	fail := func(what string, err error) error {
		stop()
		_ = sc.Close()
		return s.stepErr(ctx, what, err)
	}

	ch, creqs, err := sc.OpenChannel("session", nil)
	if err != nil {
		return nil, fail("open channel", err)
	}
	go ssh.DiscardRequests(creqs)
	ok, err := ch.SendRequest("subsystem", true, []byte(subsystemRequest))
	if err != nil || !ok {
		if err == nil {
			err = errors.New("the server refused the sftp subsystem")
		}
		return nil, fail("subsystem", err)
	}
	cl := client.New(chanConn{Channel: ch, sc: sc}, cfg.Client)
	info, err := cl.Init(ctx)
	if err != nil {
		stop()
		_ = cl.Close()
		return nil, err
	}
	if !stop() {
		// ctx ended just after the exchange: the socket is closed.
		_ = cl.Close()
		return nil, fmt.Errorf("sftp: connect: %w", ctx.Err())
	}
	_ = nc.SetDeadline(time.Time{})
	s.log.Debug(ctx, "sftp connected", slog.String(logx.KeyHost, cfg.host()))
	keyMu.Lock()
	accepted := want
	keyMu.Unlock()
	return &Conn{Client: cl, Info: info, sc: sc, hostKey: accepted}, nil
}

// stepErr wraps the failure of one step after the handshake. When ctx ended
// or the socket deadline, which is ctx's, passed, the error matches the
// context error.
func (s *Session) stepErr(ctx context.Context, what string, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return fmt.Errorf("sftp: %s: %w: %w", what, cerr, err)
	}
	// The socket deadline is ctx's deadline and can fire a moment before ctx
	// itself reports it, which shows as a closed connection.
	dl, ok := ctx.Deadline()
	if errors.Is(err, os.ErrDeadlineExceeded) || (ok && !time.Now().Before(dl)) {
		return fmt.Errorf("sftp: %s: %w: %w", what, context.DeadlineExceeded, err)
	}
	return fmt.Errorf("sftp: %s: %w", what, err)
}

// pinnedErr is the error for a host that shows another key than the one this
// session accepted.
func pinnedErr(hostname string, pin []byte, key ssh.PublicKey) error {
	he := &HostKeyError{
		Host:        hostname,
		KeyType:     key.Type(),
		Fingerprint: ssh.FingerprintSHA256(key),
		Changed:     true,
		Lines:       []string{"accepted earlier by this session"},
	}
	if pk, err := ssh.ParsePublicKey(pin); err == nil {
		he.Known = []string{ssh.FingerprintSHA256(pk)}
	}
	return he
}

// pinnedAlgorithms returns the signature algorithms that fit key.
func pinnedAlgorithms(key ssh.PublicKey) []string {
	if key.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{key.Type()}
}

// handshakeErr turns an ssh handshake failure into one of this package's
// errors where it can tell which.
func (s *Session) handshakeErr(ctx context.Context, err error, a *auth) error {
	var he *HostKeyError
	if errors.As(err, &he) {
		return he
	}
	if errors.Is(err, ErrAuth) {
		a.settle(false)
		return err
	}
	if ctx.Err() != nil {
		return fmt.Errorf("sftp: connect %s: %w", s.cfg.Addr, ctx.Err())
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		// The socket deadline is the context's deadline.
		return fmt.Errorf("sftp: connect %s: %w: %w", s.cfg.Addr, context.DeadlineExceeded, err)
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		a.settle(false)
		if extra := a.skippedText(); extra != "" {
			return fmt.Errorf("%w: %w (%s)", ErrAuth, err, extra)
		}
		return fmt.Errorf("%w: %w", ErrAuth, err)
	}
	return fmt.Errorf("sftp: connect %s: %w", s.cfg.Addr, err)
}

// keepAlive starts the keepalive goroutine for c.
func (s *Session) keepAlive(c *Conn) {
	iv := s.cfg.KeepAlive
	if iv <= 0 {
		return
	}
	s.wg.Go(func() {
		t := time.NewTicker(iv)
		defer t.Stop()
		for {
			select {
			case <-t.C:
			case <-c.Client.Done():
				return
			case <-s.done:
				return
			}
			res := make(chan error, 1)
			s.wg.Go(func() {
				// A server that does not know the request answers "failure",
				// which still proves the connection works.
				_, _, err := c.sc.SendRequest("keepalive@openssh.com", true, nil)
				res <- err
			})
			timeout := time.NewTimer(iv)
			var err error
			select {
			case err = <-res:
				timeout.Stop()
			case <-timeout.C:
				err = errors.New("no answer to keepalive")
			case <-c.Client.Done():
				timeout.Stop()
				return
			case <-s.done:
				timeout.Stop()
				return
			}
			if err != nil {
				s.log.Debug(context.Background(), "sftp keepalive failed", slog.Any(logx.KeyErr, err))
				_ = c.Close()
				return
			}
		}
	})
}
