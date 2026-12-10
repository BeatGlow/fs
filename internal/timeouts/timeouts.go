// Package timeouts holds the default timeouts shared by the protocol
// packages, so that a file system opened without options behaves the same
// whatever its protocol.
//
// Each protocol package still exports its own Default* constants, set from
// these. A package that needs a different value defines it locally and says
// why in a comment next to it.
package timeouts

import "time"

const (
	// Dial bounds establishing a TCP connection.
	Dial = 10 * time.Second

	// TLSHandshake bounds a TLS handshake.
	TLSHandshake = 10 * time.Second

	// Call bounds one request and its answer: an RPC call, an SFTP
	// request, or the wait for HTTP response headers.
	Call = 30 * time.Second

	// Stall fails a body read that has delivered fewer than 64 KiB in this
	// much read time.
	Stall = 30 * time.Second

	// Retry bounds how long an operation keeps retrying and reconnecting
	// after transient failures.
	Retry = time.Minute

	// KeepAlive is the interval between protocol-level keepalive requests
	// that detect a dead link.
	KeepAlive = 30 * time.Second
)
