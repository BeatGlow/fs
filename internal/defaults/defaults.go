// Package defaults holds the defaults shared by the protocol packages, so
// that a file system opened without options behaves the same whatever its
// protocol: timeouts, and the limits that protect the caller rather than
// follow from a wire format.
//
// Each protocol package still exports its own Default* constants, set from
// these. A package that needs a different value defines it locally and says
// why in a comment next to it. Defaults shared only by the HTTP-based
// packages live in internal/httpx.
package defaults

import "time"

// Timeouts.
const (
	// DialTimeout bounds establishing a TCP connection.
	DialTimeout = 10 * time.Second

	// TLSHandshakeTimeout bounds a TLS handshake.
	TLSHandshakeTimeout = 10 * time.Second

	// CallTimeout bounds one request and its answer: an RPC call, an SFTP
	// request, or the wait for HTTP response headers.
	CallTimeout = 30 * time.Second

	// StallTimeout fails a body read that has delivered fewer than 64 KiB
	// in this much read time.
	StallTimeout = 30 * time.Second

	// RetryTimeout bounds how long an operation keeps retrying and
	// reconnecting after transient failures.
	RetryTimeout = time.Minute

	// KeepAlive is the interval between protocol-level keepalive requests
	// that detect a dead link.
	KeepAlive = 30 * time.Second
)

// Limits.
const (
	// MaxReadFile caps the bytes ReadFile returns: 256 MiB.
	MaxReadFile = 256 << 20

	// MaxOpenFiles bounds the files open at once on one file system.
	MaxOpenFiles = 64

	// MaxEntries bounds the entries of one directory listing.
	MaxEntries = 100000

	// UserAgent identifies the library in protocols that send one.
	UserAgent = "github.com/BeatGlow/fs"
)
