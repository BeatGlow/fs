package v4

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

const (
	initialBackoff = 50 * time.Millisecond
	maxBackoff     = 2 * time.Second
)

// withTimeout runs fn under the per-call timeout.
func (c *Client) withTimeout(ctx context.Context, fn func(context.Context) error) error {
	if c.cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cfg.CallTimeout)
		defer cancel()
	}
	return fn(ctx)
}

// callOnce sends one COMPOUND on the current connection under the per-call
// timeout. It is the session's transport.
func (c *Client) callOnce(ctx context.Context, cp *nfs4.Compound) (*nfs4.Result, error) {
	var res *nfs4.Result
	err := c.withTimeout(ctx, func(ctx context.Context) (err error) {
		res, err = c.tp.call(ctx, cp)
		return err
	})
	return res, err
}

// do sends cp, retrying NFS4ERR_DELAY and NFS4ERR_GRACE within the retry
// budget and replacing a broken connection. A server failure that stays
// is returned in the Result; the error covers only transport and decode
// problems.
//
// On 4.0 a request that was cut off by a lost connection is sent again
// as it is: the compounds here are reads, and OPEN, OPEN_CONFIRM and CLOSE
// carry the same open-owner sequence ID, so the server answers a repeat
// from its record of the last one. On 4.1 and later the session repeats
// the request on the same slot.
func (c *Client) do(ctx context.Context, cp *nfs4.Compound) (*nfs4.Result, error) {
	if c.closed.Load() {
		return nil, errClosed
	}
	cp.Minor = c.minor
	c.touch()
	deadline := time.Now().Add(c.cfg.RetryTimeout)
	backoff := initialBackoff
	reconnects := 0
	for {
		var res *nfs4.Result
		var err error
		if c.sess != nil {
			// The session bounds each RPC itself; the whole request may
			// also wait for a slot and for a reconnect.
			sctx, cancel := ctx, context.CancelFunc(func() {})
			if c.cfg.CallTimeout > 0 {
				sctx, cancel = context.WithTimeout(ctx, c.cfg.CallTimeout+c.cfg.RetryTimeout)
			}
			res, err = c.sess.Do(sctx, cp)
			cancel()
		} else {
			res, err = c.callOnce(ctx, cp)
			if errors.Is(err, session.ErrConnLost) && reconnects < maxReconnects && ctx.Err() == nil {
				reconnects++
				if rerr := c.tp.reconnect(ctx); rerr != nil {
					return nil, c.rpcError("COMPOUND", rerr)
				}
				continue
			}
		}
		if err != nil {
			return nil, c.rpcError("COMPOUND", err)
		}
		if !res.Status.Retryable() {
			return res, nil
		}
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // jitter only
		if c.cfg.RetryTimeout <= 0 || time.Now().Add(wait).After(deadline) {
			return res, nil
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// maxReconnects bounds how often one request replaces the connection.
const maxReconnects = 4

// touch records traffic, which renews the lease implicitly.
func (c *Client) touch() { c.lastUse.Store(time.Now().UnixNano()) }

// rpcError adds context to a transport failure and detects a server that
// does not offer NFS version 4.
func (c *Client) rpcError(op string, err error) error {
	var ae *sunrpc.AcceptError
	if errors.As(err, &ae) && (ae.Stat == sunrpc.ProgMismatch || ae.Stat == sunrpc.ProgUnavail) {
		return fmt.Errorf("v4: %s: %w: %w", op, proto.ErrVersionUnsupported, err)
	}
	return fmt.Errorf("v4: %s: %w", op, err)
}

// statusError converts a compound failure into a [*proto.StatusError]. A
// minor version mismatch becomes [proto.ErrVersionUnsupported]. Other
// errors pass through.
func (c *Client) statusError(err error, name string) error {
	var oe *nfs4.OpError
	if !errors.As(err, &oe) {
		return err
	}
	if oe.Status == nfs4.NFS4ERR_MINOR_VERS_MISMATCH {
		return fmt.Errorf("v4: server rejected minor version %d: %w", c.minor, proto.ErrVersionUnsupported)
	}
	op := "COMPOUND"
	if oe.Index >= 0 {
		op = oe.OpName()
	}
	return &proto.StatusError{
		Version: c.version,
		Op:      op,
		Status:  uint32(oe.Status), //nolint:gosec // statuses are small and non-negative
		Name:    name,
		Text:    strings.TrimSpace(oe.Status.String()),
	}
}
