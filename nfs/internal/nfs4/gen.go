// Package nfs4 holds the NFSv4.x protocol types generated from the XDR in
// docs/nfs/xdr, plus the helpers built on top of them.
package nfs4

//go:generate go run personal/fs/internal/xdrgen/cmd/xdrgen -in rpc_types.x -in ../../../docs/nfs/xdr/nfs4_2_prot.x -pkg nfs4 -out zz_generated.go -roots roots.txt -prefix-strip
