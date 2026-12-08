// Package fs provides a read-only filesystem abstraction that extends io/fs.FS with Type discovery.
//
// The package supports a flexible hierarchy of filesystem implementations:
//   - io/fs.FS-compatible filesystems with a Type() string method for runtime identification
//   - Union: combines multiple filesystems with a fixed priority order
//   - Mount: creates a filesystem tree with different implementations at different paths
//   - OpenRoot and Root: convenient helpers for opening and querying filesystems
//   - MemFS: an in-memory filesystem implementation
//   - Wrappers: idiomatic io/fs function wrappers (Sub, ReadFile, etc.)
//
// A global registry allows registering and opening filesystems by kind string:
//
//	// Built-in kinds: "file" (os.DirFS) and "memory" (MemFS)
//	fs, err := fs.Open(ctx, "file:///srv/data")  // os.DirFS("/srv/data")
//
// Third-party filesystems can register new kinds:
//
//	// E.g., an NFS filesystem implementation registers itself
//	fs.Register("nfs", func(ctx context.Context, uri string) (fs.FS, error) {
//		return NewNFSFS(uri)
//	})
//	nfs, err := fs.Open(ctx, "nfs://server/export")
//
// # Network use
//
// Network file systems implement three optional contracts that help long
// scans and media playback:
//
//   - Cancellation: every FS and File method has a Context variant
//     (OpenContext, ReadContext, ...); a nil context means no cancellation.
//   - Incremental indexing: FileInfo values (including DirEntry.Info, which
//     costs no extra round trip on network file systems) may implement
//     IdentityInfo; FileID and Version give a stable identity and a change
//     token.
//   - Efficient reads: regular files returned by the file systems in this
//     module implement io.ReaderAt and io.Seeker, so players can seek and
//     read small ranges (tags at the start or end of a file) without
//     reading the whole file.
package fs
