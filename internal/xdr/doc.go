// Package xdr implements the External Data Representation standard.
//
// ONC RPC and NFS use it; the standard is RFC 4506.
//
// Encoding appends to a byte slice and cannot fail except for values that
// violate a declared limit. Decoding operates on a complete in-memory
// buffer (one RPC record) and enforces [Limits] so that untrusted input
// cannot cause large allocations.
package xdr
