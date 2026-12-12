package smb

import (
	"context"
	"errors"
	gofs "io/fs"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/statex"
)

// The states this package reports, under shorter names for link.go, which
// imports io/fs under the name fs.
const (
	stateConnected    = fs.StateConnected
	stateReconnecting = fs.StateReconnecting
)

// failState returns the state that a failed dial or reconnect with err
// leaves the FS in. An error that fits no class, and one that only shows the
// server answered (a missing share, say), still means the FS is not usable,
// so both give [fs.StateUnreachable].
func failState(err error) fs.State {
	if s, ok := statex.StateOf(err); ok && s != fs.StateConnected {
		return s
	}
	return fs.StateUnreachable
}

// reportGaveUp reports that a reconnect ended with err. It says nothing when
// the FS was closed, or when the caller's ctx ended (a background context if it cannot end):
// a caller that gave up tells nothing about the server. RetryTimeout running
// out only ends a context derived inside the redial, so it is reported.
func (c *core) reportGaveUp(ctx context.Context, err error) {
	if errors.Is(err, gofs.ErrClosed) || ctx.Err() != nil {
		return
	}
	c.state.Set(failState(err), err)
}

// Ping sends one SMB2 ECHO on the current connection and waits for the
// answer. It goes through the same path as any other call, so a lost
// connection is dialed again first (see Options.RetryTimeout) and the
// result updates the state reported to [fs.WithStateFunc]. The whole call,
// reconnecting included, takes no longer than Options.CallTimeout (?timeout=,
// default 30s) or ctx, whichever ends first. A nil ctx means no cancellation
// beyond the timeout. On a closed FS the error matches [io/fs.ErrClosed].
func (f *FS) Ping(ctx context.Context) error {
	c := f.c
	ctx, cancel, err := c.begin(ctx, "ping", ".")
	defer cancel()
	if err != nil {
		return err
	}
	callCtx, cancelCall := context.WithTimeout(ctx, c.sessCfg.CallTimeout)
	defer cancelCall()
	err = c.call(callCtx, func(ctx context.Context, k *link) error {
		c.mu.Lock()
		sess := k.sess
		c.mu.Unlock()
		return sess.Echo(ctx)
	})
	if err != nil {
		err = c.pathError("ping", ".", err)
	}
	// The caller's ctx, not callCtx: running out of CallTimeout says the
	// server did not answer, and Observe must see that.
	c.state.Observe(ctx, err)
	return err
}
