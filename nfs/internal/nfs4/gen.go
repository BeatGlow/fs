package nfs4

//go:generate go run github.com/BeatGlow/fs/internal/xdrgen/cmd/xdrgen -in rpc_types.x -in ../../../docs/nfs/xdr/nfs4_2_prot.x -pkg nfs4 -out zz_generated.go -roots roots.txt -prefix-strip
