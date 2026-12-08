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
package fs
