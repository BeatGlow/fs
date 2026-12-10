// Package nfs4 holds the NFSv4.x protocol types generated from the XDR in
// docs/nfs/xdr, plus the helpers built on top of them.
//
// zz_generated.go comes from nfs4_2_prot.x and rpc_types.x (the RPC pieces
// that the NFS file only declares in C passthrough lines). Run go generate
// to refresh it. Only the types reachable from roots.txt are generated.
//
// # Write operations
//
// The nfs_argop4 and nfs_resop4 unions span every operation, so the argument
// and result types of write operations (WRITE, CREATE, REMOVE, ...) are
// generated too. They are plain types; nothing here prevents a caller from
// encoding them. The read-only guarantee comes from the COMPOUND builder,
// which exposes only read operations.
//
// # Names
//
// Go names follow the mapping in package xdrgen: nfs_fh4 becomes NfsFh4,
// READ4args stays READ4args, EXCHANGE_ID4args becomes EXCHANGEID4args and
// enum members keep their specification names (NFS4_OK). Struct and union
// fields lose the shared "xx_" prefix, so ca_cookie is Cookie. Union arms of
// struct or union type are pointers; the others are values.
//
// Decoded attribute values (fattr4.attr_vals) stay opaque; decode them with
// the Fattr4... typedefs.
package nfs4

//go:generate go run github.com/beatglow/fs/internal/xdrgen/cmd/xdrgen -in rpc_types.x -in ../../../docs/nfs/xdr/nfs4_2_prot.x -pkg nfs4 -out zz_generated.go -roots roots.txt -prefix-strip
