// Package v3 is the NFSv3 backend of package nfs (RFC 1813). It finds the
// MOUNT service through the portmapper (RFC 1833), mounts the export with
// MOUNT v3, and serves the read-only operations of [proto.Backend] with
// NFSv3 calls. NFSv3 is stateless, so a file needs no open or close on the
// server.
package v3
