package sunrpc

import (
	"errors"
	"fmt"
)

var (
	// ErrClosed is the failure reported by calls that were pending, or were
	// attempted, after [Client.Close].
	ErrClosed = errors.New("sunrpc: client closed")

	// ErrRecordTooLarge reports a reply record that exceeds
	// [Config.MaxRecordSize]. It makes the client unusable.
	ErrRecordTooLarge = errors.New("sunrpc: record too large")

	// ErrMalformed reports a reply that violates RFC 5531 framing or message
	// syntax: a zero-length fragment, a truncated or unknown RPC header, or a
	// message that is not a reply. It makes the client unusable.
	ErrMalformed = errors.New("sunrpc: malformed message")

	// ErrTrailingData is returned by [Client.Call] when the procedure results
	// decode successfully but do not fill the whole reply record. The client
	// stays usable.
	ErrTrailingData = errors.New("sunrpc: trailing bytes after results")
)

// Accept status values of accepted_reply (RFC 5531 §9).
const (
	ProgUnavail  uint32 = 1 // PROG_UNAVAIL: the program is not exported
	ProgMismatch uint32 = 2 // PROG_MISMATCH: the version is unsupported
	ProcUnavail  uint32 = 3 // PROC_UNAVAIL: the procedure is unsupported
	GarbageArgs  uint32 = 4 // GARBAGE_ARGS: the server could not decode the arguments
	SystemErr    uint32 = 5 // SYSTEM_ERR: the server failed internally
)

// Reject status values of rejected_reply (RFC 5531 §9).
const (
	RPCMismatch uint32 = 0 // RPC_MISMATCH: the server does not speak RPC version 2
	AuthError   uint32 = 1 // AUTH_ERROR: the server refused the credentials
)

// AcceptError is returned when the server accepted the call but did not
// report SUCCESS (MSG_ACCEPTED with a non-SUCCESS accept_stat).
type AcceptError struct {
	Stat      uint32 // accept_stat, for example [ProcUnavail]
	Low, High uint32 // supported version range; set only for [ProgMismatch]
}

// Error implements error.
func (e *AcceptError) Error() string {
	name, ok := acceptNames[e.Stat]
	if !ok {
		name = fmt.Sprintf("accept_stat(%d)", e.Stat)
	}
	if e.Stat == ProgMismatch {
		return fmt.Sprintf("sunrpc: call not executed: %s (server supports versions %d to %d)", name, e.Low, e.High)
	}
	return "sunrpc: call not executed: " + name
}

var acceptNames = map[uint32]string{
	ProgUnavail:  "PROG_UNAVAIL",
	ProgMismatch: "PROG_MISMATCH",
	ProcUnavail:  "PROC_UNAVAIL",
	GarbageArgs:  "GARBAGE_ARGS",
	SystemErr:    "SYSTEM_ERR",
}

// RejectError is returned when the server denied the call (MSG_DENIED).
type RejectError struct {
	Stat      uint32 // reject_stat: [RPCMismatch] or [AuthError]
	AuthStat  uint32 // auth_stat; set only for [AuthError]
	Low, High uint32 // supported RPC version range; set only for [RPCMismatch]
}

// Error implements error.
func (e *RejectError) Error() string {
	switch e.Stat {
	case RPCMismatch:
		return fmt.Sprintf("sunrpc: call denied: RPC_MISMATCH (server supports RPC versions %d to %d)", e.Low, e.High)
	case AuthError:
		return fmt.Sprintf("sunrpc: call denied: AUTH_ERROR (auth_stat %d)", e.AuthStat)
	default:
		return fmt.Sprintf("sunrpc: call denied: reject_stat(%d)", e.Stat)
	}
}
