package nfs3

//go:generate go run github.com/BeatGlow/fs/internal/xdrgen/cmd/xdrgen -in nfs3_consts.x -in ../../../docs/nfs/xdr/nfs3_prot.x -in ../../../docs/nfs/xdr/mount3_prot.x -in ../../../docs/nfs/xdr/portmap_prot.x -pkg nfs3 -out zz_generated.go -roots roots.txt -prefix-strip
