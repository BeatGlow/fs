// Package v4 implements the NFSv4 protocol backend, a [proto.Backend].
//
// # Minor versions
//
// NFSv4.0 needs no session: reads use the anonymous stateid, so the client
// sets up no client ID and runs no lease renewal.
//
// NFSv4.1 and 4.2 run over a session (package session): [Dial] exchanges a
// client ID, creates a session without a back channel and sends
// RECLAIM_COMPLETE. Every compound then carries SEQUENCE, and a goroutine
// renews the lease while the client is idle. On 4.2, Read uses READ_PLUS
// and falls back to READ when the server answers NFS4ERR_NOTSUPP.
//
// # State and recovery
//
// [Client.Open] opens files with OPEN and reads with the open stateid; on
// 4.0 it needs the directory and name the handle came from (LOOKUP and
// READDIR record them), else the file reads statelessly. On 4.0 the client
// sets up a client ID with SETCLIENTID and sends RENEW when idle for a
// third of the lease. When the server loses open state (a new client ID, an
// expired lease, a restart), the next read of a file opens it again, if its
// change attribute is unchanged; otherwise reads fail with [ErrStateLost],
// which also wraps [io/fs.ErrClosed].
//
// A broken connection is replaced with a new one, with backoff within the
// retry budget. On 4.0 the request is sent again as it was; on 4.1 and
// later the session binds the new connection and repeats the request on
// the same slot.
//
// A server that rejects the minor version makes Dial return an error that
// wraps [proto.ErrVersionUnsupported].
//
// Every call runs under the configured per-call timeout. A server answer of
// NFS4ERR_DELAY or NFS4ERR_GRACE is retried with exponential backoff and
// jitter until the retry budget is spent.
package v4
