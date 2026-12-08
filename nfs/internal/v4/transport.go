package v4

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"personal/fs/internal/sunrpc"
	"personal/fs/nfs/internal/nfs4"
	"personal/fs/nfs/internal/proto"
	"personal/fs/nfs/internal/v4/session"
)

// errClosed is returned for calls on a closed client.
var errClosed = fmt.Errorf("v4: client closed: %w", sunrpc.ErrClosed)

// transport owns the RPC connection and replaces it when it breaks. It
// builds a new [sunrpc.Client] on a new connection; callers see only
// errors that wrap [session.ErrConnLost].
type transport struct {
	cfg proto.Config

	mu     sync.Mutex
	rpc    *sunrpc.Client
	closed bool
}

func newTransport(ctx context.Context, cfg proto.Config) (*transport, error) {
	t := &transport{cfg: cfg}
	rpc, err := t.dial(ctx)
	if err != nil {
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
func (t *transport) reconnect(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errClosed
	}
	if !dead(t.rpc) {
		return nil
	}
	_ = t.rpc.Close()
	deadline := time.Now().Add(t.cfg.RetryTimeout)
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
			t.rpc = rpc
			if t.cfg.Logger != nil {
				t.cfg.Logger.Info("nfs: reconnected", "addr", t.cfg.Addr)
			}
			return nil
		}
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // jitter only
		if ctx.Err() != nil || t.cfg.RetryTimeout <= 0 || time.Now().Add(wait).After(deadline) {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (t *transport) ping(ctx context.Context, rpc *sunrpc.Client) error {
	if t.cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.cfg.CallTimeout)
		defer cancel()
	}
	return rpc.Call(ctx, nfs4.NFSPROC4_NULL, nil, nil)
}

func (t *transport) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	_ = t.rpc.Close()
}
