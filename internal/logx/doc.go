// Package logx implements a nil-safe wrapper around [log/slog].
//
// Every file system in this module logs through it.
//
// The nil [Logger] (a Logger with no [slog.Logger], also the zero value) is
// disabled: its methods return immediately, so callers on hot paths pay one
// branch and build no attributes. Packages hold a Logger in an unexported
// field; only package fs exposes *[slog.Logger], through
// [github.com/BeatGlow/fs.WithLogger].
//
// Levels: Debug for protocol events (reconnects, retries, session rebuilds,
// listing restarts), Warn for degraded or insecure behaviour (TLS
// verification off, plain-text authentication, failed recovery). Errors are
// returned to the caller, never logged and returned. Messages never contain
// secrets: no passwords, credentials, URL userinfo or Authorization headers.
package logx
