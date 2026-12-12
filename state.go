package fs

import (
	"context"
	"errors"
	"fmt"
	"strconv"
)

// State is the condition of the connection behind a file system, as the
// function given to [WithStateFunc] hears it.
type State int

// States reported to the function given to [WithStateFunc]. Every protocol
// reports the same set.
const (
	// StateConnecting means the file system is dialing and logging in.
	StateConnecting State = iota

	// StateConnected means the last connection attempt, request or [Ping]
	// reached the server and it answered.
	StateConnected

	// StateReconnecting means the connection was lost and the file system is
	// dialing again. Calls wait until it is back or gives up.
	StateReconnecting

	// StateAuthRequired means the server refused the login ([ErrAuth]), so
	// the application has to supply other credentials and open the file
	// system again.
	StateAuthRequired

	// StateTrustRequired means the server's host key or certificate was not
	// trusted ([ErrUntrusted]).
	StateTrustRequired

	// StateUnreachable means the server could not be reached, a reconnect
	// gave up, or the server is no longer the one first connected to
	// ([ErrServerChanged]); open the file system again to accept a changed
	// server. A later call or Ping that reaches the server reports
	// StateConnected again where the protocol can recover.
	StateUnreachable

	// StateClosed means Close was called. It is always the last state, and it
	// is reported exactly once.
	StateClosed
)

var stateNames = [...]string{
	StateConnecting:    "connecting",
	StateConnected:     "connected",
	StateReconnecting:  "reconnecting",
	StateAuthRequired:  "auth-required",
	StateTrustRequired: "trust-required",
	StateUnreachable:   "unreachable",
	StateClosed:        "closed",
}

// String returns the state's name in lower case, such as "auth-required".
func (s State) String() string {
	if s >= 0 && int(s) < len(stateNames) {
		return stateNames[s]
	}
	return "State(" + strconv.Itoa(int(s)) + ")"
}

// Pinger is implemented by a file system that can check its server with one
// cheap round trip, such as an SMB ECHO, an NFS NULL call, an FTP NOOP or an
// HTTP HEAD of the root. The result also updates the state reported to
// [WithStateFunc].
type Pinger interface {
	// Ping makes one round trip to the server and returns its error, if any.
	// It takes the same path as any other call, so where the protocol
	// reconnects for a call it reconnects for a Ping too. It waits no longer
	// than the protocol's call timeout or ctx, whichever ends first.
	Ping(ctx context.Context) error
}

// Ping checks the server behind fsys with [Pinger.Ping]. For a file system
// that is not a Pinger it returns an error matching [errors.ErrUnsupported].
func Ping(ctx context.Context, fsys FS) error {
	p, ok := fsys.(Pinger)
	if !ok {
		return fmt.Errorf("fs: ping %s: %w", fsys.Type(), errors.ErrUnsupported)
	}
	return p.Ping(ctx)
}
