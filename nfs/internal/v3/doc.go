// Package v3 is the NFSv3 backend of package nfs (RFC 1813). It finds the
// MOUNT service through the portmapper (RFC 1833), mounts the export with
// MOUNT v3, and serves the read-only operations of [proto.Backend] with
// NFSv3 calls. NFSv3 is stateless, so a file needs no open or close on the
// server.
//
// # Connections
//
// Dial opens a short connection to the portmapper (unless the options give
// the MOUNT port) and another to MOUNT for MNT, then keeps one connection to
// NFS. Close sends UMNT on a new connection. Every connection comes from
// the configured dialer. A lost NFS connection is replaced on the next call,
// and the call is sent again, which is safe because every procedure here
// reads.
//
// # Authentication
//
// The client sends AUTH_SYS, or AUTH_NONE when anonymous. Dial fails with
// [ErrUnsupportedAuth] when the MNT reply does not list that flavor. An empty
// list means AUTH_SYS.
//
// # Directories
//
// ReadDir uses READDIRPLUS, so listings carry attributes and handles. A
// server that answers NFS3ERR_NOTSUPP gets READDIR for the rest of the
// client's life.
package v3
