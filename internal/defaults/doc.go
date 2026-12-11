// Package defaults provides the timeouts and limits that the protocol packages
// share.
//
// With them, a file system opened without options behaves the same whatever its
// protocol. The limits here are those that protect the caller; limits that
// follow from a wire format stay in the protocol packages.
//
// Each protocol package still exports its own Default* constants, set from
// these. A package that needs a different value defines it locally and says
// why in a comment next to it. Defaults shared only by the HTTP-based
// packages live in internal/httpx.
package defaults
