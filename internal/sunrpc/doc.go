// Package sunrpc implements an ONC RPC client.
//
// It speaks version 2 (RFC 5531) over a stream connection, with record marking
// (RFC 5531 §11), AUTH_NONE and AUTH_SYS credentials, and XID-based call
// multiplexing.
//
// # Concurrency
//
// A [Client] is safe for concurrent use. Any number of goroutines may call
// [Client.Call] at once, up to [Config.MaxInFlight]; further callers block
// until a slot frees up or their context ends. Requests are written to the
// connection one at a time, and replies may arrive in any order. One reader
// goroutine, started by [NewClient], reads every reply record and hands it to
// the call waiting on its transaction ID (XID). Replies for XIDs nobody waits
// for, for example because the call's context ended first, are dropped.
//
// # Ownership
//
// [NewClient] takes ownership of the [net.Conn]. The caller must not read,
// write or close it afterwards; [Client.Close] closes it. Results are decoded
// into the caller's value before Call returns, and the client keeps no
// reference to the reply buffer.
//
// # Failure model
//
// Cancelling a call's context abandons that call only. Anything that leaves the
// byte stream in an unknown state makes the whole client unusable. That covers
// a read or write error, a record that breaks the framing rules or exceeds
// [Config.MaxRecordSize], and a reply whose RPC header cannot be decoded. The
// client then closes the connection, fails every pending call, closes the
// channel returned by [Client.Done] and reports the cause from [Client.Err]. A
// dead client never recovers; the caller creates a new one on a new connection.
//
// A reply that the server accepted but did not execute successfully
// (for example PROC_UNAVAIL) or that it denied is not a connection failure.
// The call returns an [*AcceptError] or [*RejectError] and the client stays
// usable.
package sunrpc
