package session

import (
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

func (c chanConn) Close() error {
	err := c.Channel.Close()
	if cerr := c.sc.Close(); err == nil || errors.Is(err, io.EOF) {
		err = cerr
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

	// noKI is set once a server has shown that it breaks the
	// keyboard-interactive exchange; see connect.
	noKI atomic.Bool

	mu     sync.Mutex
	cur    *Conn
	gen    uint64
	closed bool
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
	c, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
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
	cur := s.cur
	s.mu.Unlock()
	var err error
	if cur != nil {
		err = cur.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Session) redial(ctx context.Context) (*Conn, error) {
	if s.cfg.RetryTimeout <= 0 {
		s.mu.Lock()
		cur := s.cur
		s.mu.Unlock()
		var cause error
		if cur != nil {
			cause = cur.Client.Err()
		}
		return nil, fmt.Errorf("sftp: connection lost and reconnecting is disabled: %w", cause)
	}
	start := time.Now()
	backoff := backoffStart
	for attempt := 1; ; attempt++ {
		c, err := s.connect(ctx)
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

	hk, algs, err := cfg.hostKey(ctx)
	if err != nil {
		return nil, err
	}
	a := &auth{cfg: cfg, ctx: ctx}
	defer a.close()
	methods, err := a.methods(interactive)
	if err != nil {
		return nil, err
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("%w: no authentication method (no password, key file or agent)", ErrAuth)
	}
	sshCfg := &ssh.ClientConfig{
		User:              cfg.User,
		Auth:              methods,
		HostKeyCallback:   hk,
		HostKeyAlgorithms: algs,
		Timeout:           cfg.dialTimeout(),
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
	// ctx ends the handshake by closing the socket.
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
	if !stop() {
		// ctx ended just after the handshake: the socket is closed.
		_ = sconn.Close()
		return nil, fmt.Errorf("sftp: connect: %w", ctx.Err())
	}
	_ = nc.SetDeadline(time.Time{})
	sc := ssh.NewClient(sconn, chans, reqs)

	ch, creqs, err := sc.OpenChannel("session", nil)
	if err != nil {
		_ = sc.Close()
		return nil, fmt.Errorf("sftp: open channel: %w", err)
	}
	go ssh.DiscardRequests(creqs)
	ok, err := ch.SendRequest("subsystem", true, []byte(subsystemRequest))
	if err != nil || !ok {
		_ = sc.Close()
		if err == nil {
			err = errors.New("the server refused the sftp subsystem")
		}
		return nil, fmt.Errorf("sftp: subsystem: %w", err)
	}
	cl := client.New(chanConn{Channel: ch, sc: sc}, cfg.Client)
	info, err := cl.Init(ctx)
	if err != nil {
		_ = cl.Close()
		return nil, err
	}
	s.log.Debug(ctx, "sftp connected", slog.String(logx.KeyHost, cfg.host()))
	return &Conn{Client: cl, Info: info, sc: sc}, nil
}

// handshakeErr turns an ssh handshake failure into one of this package's
// errors where it can tell which.
func (s *Session) handshakeErr(ctx context.Context, err error, a *auth) error {
	var he *HostKeyError
	if errors.As(err, &he) {
		return he
	}
	if errors.Is(err, ErrAuth) {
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
		a.mu.Lock()
		extra := strings.Join(a.keyErrs, "; ")
		a.mu.Unlock()
		if extra != "" {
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
