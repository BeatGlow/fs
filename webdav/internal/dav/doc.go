// Package dav implements the WebDAV wire format.
//
// It covers what a read-only client needs: PROPFIND and REPORT request bodies,
// a streaming multistatus decoder with hard limits, and validation of the href
// values a server sends back.
//
// Everything a server sends is untrusted. The decoder works token by token
// over [encoding/xml], never unmarshals into structs, rejects DTD directives,
// and enforces limits on total bytes, response count, element depth and the
// length of every text field (see [Config]).
//
// The package follows RFC 4918 (WebDAV), RFC 6578 (sync-collection) and
// RFC 8144 (Prefer: return=minimal). It does no network I/O.
package dav
