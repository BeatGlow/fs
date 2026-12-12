package v3

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

const (
	initialBackoff = 50 * time.Millisecond
	maxBackoff     = 2 * time.Second
)

// transport owns the NFS connection and replaces it when it breaks. NFSv3
// keeps no state on the server, so a new connection needs no recovery.
type transport struct {
	cfg proto.Config

	// mu guards rpc and closed. It is held only to read or swap them, never
	// across a dial, a call or a wait.
	mu     sync.Mutex
	rpc    *sunrpc.Client
	closed bool

	// reconnecting has capacity 1 and serializes reconnects. A caller waits
	// for it with ctx, so a slow reconnect never blocks anything else.
	reconnecting chan struct{}

	life   context.Context //nolint:containedctx // ends when the transport closes, to stop a reconnect in progress
	cancel context.CancelFunc
}

func newTransport(ctx context.Context, cfg proto.Config) (*transport, error) {
	t := &transport{cfg: cfg, reconnecting: make(chan struct{}, 1)}
	t.life, t.cancel = context.WithCancel(context.Background())
	rpc, err := t.dial(ctx)
	if err != nil {
		t.cancel()
		return nil, err
	}
	t.rpc = rpc
	return t, nil
}

func (t *transport) dial(ctx context.Context) (*sunrpc.Client, error) {
	conn, err := dialConn(ctx, t.cfg, t.cfg.Addr)
	if err != nil {
		return nil, err
	}
	rc, err := rpcConfig(t.cfg, nfs3.NFS_PROGRAM, nfs3.NFS_V3, false)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return sunrpc.NewClient(conn, rc), nil
}

func (t *transport) current() *sunrpc.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.rpc
}

// dead reports whether rpc can no longer carry calls.
func dead(rpc *sunrpc.Client) bool {
	select {
	case <-rpc.Done():
		return true
	default:
		return false
	}
}

// backoffWait returns the jittered wait for the given backoff step.
func backoffWait(backoff time.Duration) time.Duration {
	return backoff/2 + rand.N(backoff/2+1) //nolint:gosec // jitter only
}

// reconnect replaces the connection if it is broken, and does nothing if it
// is healthy, so concurrent callers share one new connection. It dials with
// exponential backoff until the retry budget or ctx runs out; with no budget
// it tries once.
//
// Reconnects are serialized, but a caller waits for its turn only as long as
// ctx lives, and transport.close ends a reconnect in progress.
func (t *transport) reconnect(ctx context.Context) error {
	select {
	case t.reconnecting <- struct{}{}:
		defer func() { <-t.reconnecting }()
	case <-ctx.Done():
		return ctx.Err()
	case <-t.life.Done():
		return errClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(t.life, cancel)() // close ends the dial and the backoff

	t.mu.Lock()
	closed, old := t.closed, t.rpc
	t.mu.Unlock()
	if closed {
		return errClosed
	}
	if !dead(old) {
		return nil // another caller reconnected while this one waited
	}
	cause := old.Err()
	_ = old.Close()
	t.notify(proto.ConnReconnecting, cause)
	err := t.redial(ctx, time.Now().Add(t.cfg.RetryTimeout))
	switch {
	case err == nil:
		t.notify(proto.ConnRestored, nil)
	case ctx.Err() == nil && t.life.Err() == nil:
		// The retry budget ran out: not the caller's context, not Close.
		t.notify(proto.ConnGaveUp, err)
	}
	return err
}

// notify tells cfg.OnConn about ev, if it is set.
func (t *transport) notify(ev proto.ConnEvent, err error) {
	if t.cfg.OnConn != nil {
		t.cfg.OnConn(ev, err)
	}
}

// redial dials with backoff until it has a working connection, deadline
// passes or ctx ends.
func (t *transport) redial(ctx context.Context, deadline time.Time) error {
	backoff := initialBackoff
	for {
		rpc, err := t.dial(ctx)
		if err == nil {
			// A port proxy accepts connections while the server behind it
			// is still starting, then drops them. Only a NULL call that
			// gets an answer proves the server is there.
			err = t.ping(ctx, rpc)
			if err != nil {
				_ = rpc.Close()
			}
		}
		if err == nil {
			if !t.swap(rpc) {
				_ = rpc.Close()
				return errClosed
			}
			t.cfg.Logger.Debug(ctx, "nfs: reconnected", slog.String(logx.KeyHost, t.cfg.Addr), slog.String(logx.KeyVersion, version))
			return nil
		}
		if t.life.Err() != nil {
			return errClosed
		}
		wait := backoffWait(backoff)
		if ctx.Err() != nil || t.cfg.RetryTimeout <= 0 || time.Now().Add(wait).After(deadline) {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			if t.life.Err() != nil {
				return errClosed
			}
			return ctx.Err()
		case <-timer.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// swap installs rpc as the connection unless the transport has closed.
func (t *transport) swap(rpc *sunrpc.Client) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.rpc = rpc
	return true
}

func (t *transport) ping(ctx context.Context, rpc *sunrpc.Client) error {
	if t.cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.cfg.CallTimeout)
		defer cancel()
	}
	return nfs3.Null(ctx, rpc)
}

// close marks the transport closed and closes the connection. It does not
// wait for a reconnect in progress, which ends on its own.
func (t *transport) close() {
	t.mu.Lock()
	t.closed = true
	rpc := t.rpc
	t.mu.Unlock()
	t.cancel()
	_ = rpc.Close()
}
