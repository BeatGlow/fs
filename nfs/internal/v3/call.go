package v3

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// maxReconnects bounds how often one request replaces the connection.
const maxReconnects = 4

// do runs call on the current connection under the per-call timeout. It
// replaces a broken connection and repeats the call, and it repeats a call
// that the server answered with NFS3ERR_JUKEBOX after a growing pause, until
// the retry budget runs out. Every procedure this client sends only reads,
// so repeating one is safe.
//
// The error is that of the last attempt, not yet converted: see
// [Client.opError]. A nil ctx means no cancellation and no deadline.
func (c *Client) do(ctx context.Context, call func(context.Context, *sunrpc.Client) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.closed.Load() {
		return errClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(c.cfg.RetryTimeout)
	backoff := initialBackoff
	reconnects, attempt := 0, 0
	for {
		rpc := c.tp.current()
		err := c.attempt(ctx, rpc, call)
		if err == nil {
			return nil
		}
		if c.closed.Load() {
			return errClosed
		}
		if ctx.Err() != nil {
			return err
		}
		if dead(rpc) {
			if reconnects >= maxReconnects {
				return err
			}
			reconnects++
			if rerr := c.tp.reconnect(ctx); rerr != nil {
				return rerr
			}
			continue
		}
		var ne *nfs3.Error
		if !errors.As(err, &ne) || !ne.Retryable() {
			return err
		}
		attempt++
		wait := backoffWait(backoff)
		if c.cfg.RetryTimeout <= 0 || time.Now().Add(wait).After(deadline) {
			return err
		}
		c.cfg.Logger.Debug(ctx, "nfs: retrying after "+ne.Status.String(),
			slog.String(logx.KeyOp, ne.Op), slog.Int(logx.KeyAttempt, attempt), slog.Duration("wait", wait))
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-c.tp.life.Done():
			t.Stop()
			return errClosed
		case <-t.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// attempt sends one call on rpc under the per-call timeout.
func (c *Client) attempt(ctx context.Context, rpc *sunrpc.Client, call func(context.Context, *sunrpc.Client) error) error {
	if c.cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cfg.CallTimeout)
		defer cancel()
	}
	return call(ctx, rpc)
}

// opError converts the error of procedure op into the error a caller sees.
// A server status becomes a [*proto.StatusError] that carries name, the path
// component involved if any. A server without NFS version 3 wraps
// [proto.ErrVersionUnsupported].
func (c *Client) opError(op, name string, err error) error {
	if errors.Is(err, errClosed) {
		return err
	}
	var ne *nfs3.Error
	if errors.As(err, &ne) {
		return &proto.StatusError{
			Version: version,
			Op:      ne.Op,
			Status:  uint32(ne.Status), //nolint:gosec // statuses are small and non-negative
			Name:    name,
			Text:    ne.Status.String(),
		}
	}
	return rpcError(op, err)
}

// rpcError adds the procedure to a failure that is not a server status, and
// detects a server that does not offer the program version.
func rpcError(op string, err error) error {
	var ae *sunrpc.AcceptError
	if errors.As(err, &ae) && (ae.Stat == sunrpc.ProgMismatch || ae.Stat == sunrpc.ProgUnavail) {
		return fmt.Errorf("v3: %s: %w: %w", op, proto.ErrVersionUnsupported, err)
	}
	return fmt.Errorf("v3: %s: %w", op, err)
}
