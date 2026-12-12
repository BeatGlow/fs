package v4

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

// errClosed is returned for calls on a closed client.
var errClosed = fmt.Errorf("v4: client closed: %w", sunrpc.ErrClosed)

// transport owns the RPC connection and replaces it when it breaks. It
// builds a new [sunrpc.Client] on a new connection; callers see only
// errors that wrap [session.ErrConnLost].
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
	conn, err := dialConn(ctx, t.cfg)
	if err != nil {
		return nil, err
	}
	rpcCfg, err := rpcConfig(t.cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return sunrpc.NewClient(conn, rpcCfg), nil
}

func (t *transport) current() *sunrpc.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.rpc
}

func dead(rpc *sunrpc.Client) bool {
	select {
	case <-rpc.Done():
		return true
	default:
		return false
	}
}

// call sends one COMPOUND. A failure that leaves the connection unusable
// is wrapped with [session.ErrConnLost]; the request may or may not have
// run.
func (t *transport) call(ctx context.Context, cp *nfs4.Compound) (*nfs4.Result, error) {
	rpc := t.current()
	res, err := nfs4.Call(ctx, rpc, cp)
	if err != nil && ctx.Err() == nil && dead(rpc) {
		err = fmt.Errorf("%w: %w", session.ErrConnLost, err)
	}
	return res, err
}

// null pings the server.
func (t *transport) null(ctx context.Context) error {
	rpc := t.current()
	err := rpc.Call(ctx, nfs4.NFSPROC4_NULL, nil, nil)
	if err != nil && ctx.Err() == nil && dead(rpc) {
		err = fmt.Errorf("%w: %w", session.ErrConnLost, err)
	}
	return err
}

// reconnect replaces the connection if it is broken, and does nothing if
// it is healthy, so concurrent callers share one new connection. It dials
// with exponential backoff until the retry budget or ctx runs out; with no
// budget it tries once.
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
			t.cfg.Logger.Debug(ctx, "nfs: reconnected", slog.String("addr", t.cfg.Addr))
			return nil
		}
		if t.life.Err() != nil {
			return errClosed
		}
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // jitter only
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
	return rpc.Call(ctx, nfs4.NFSPROC4_NULL, nil, nil)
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
