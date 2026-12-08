// Package fs provides a read-only file system abstraction that extends
// io/fs.FS with Type discovery and context-aware operations.
//
// The package supports a flexible hierarchy of filesystem implementations:
//   - io/fs.FS-compatible filesystems with a Type() string method for runtime identification
//   - Union: combines multiple filesystems with a fixed priority order
//   - Mount: creates a filesystem tree with different implementations at different paths
//   - OpenRoot and Root: convenient helpers for opening and querying filesystems
//   - Memory: an in-memory filesystem implementation
//   - Wrappers: idiomatic io/fs function wrappers (Sub, ReadFile, etc.)
//
// A global registry allows registering and opening filesystems by kind string:
//
//	// Built-in kinds: "file" (os.DirFS) and "memory" (Memory)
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
// # Contexts
//
// FS and File have a Context variant of every operation: OpenContext,
// StatContext, ReadDirContext and ReadFileContext on an FS, and ReadContext,
// ReadAtContext, SeekContext and ReadDirContext on a File. The plain io/fs and
// io methods (Open, Read, ReadAt, Seek, ReadDir and so on) call the Context
// variant with a nil context, so every FS and File here also satisfies the
// standard interfaces. A nil context is valid everywhere and means no
// cancellation and no deadline. When a context is done, a Context method
// returns a *PathError that wraps ctx.Err().
//
// NewReader binds a context to a File so that code written for io.Reader,
// io.ReaderAt, io.Seeker and io.WriterTo, such as io.Copy or a tag parser,
// can be cancelled:
//
//	r := fs.NewReader(ctx, f)
//	_, err := io.Copy(dst, r)
//
// WithTimeout gives every call that has no context of its own a deadline.
// Wrap adapts a plain io/fs.FS; it checks the context before each call but
// cannot interrupt a call that has started.
//
// # Network use
//
// Network file systems implement three optional contracts that help long
// scans and media playback:
//
//   - Cancellation: the Context methods above. File systems that talk to a
//     server interrupt calls that are in flight when the context ends.
//   - Incremental indexing: FileInfo values (including DirEntry.Info, which
//     costs no extra round trip on network file systems) may implement
//     IdentityInfo; FileID and Version give a stable identity and a change
//     token.
//   - Efficient reads: regular files implement io.ReaderAt and io.Seeker, so
//     players can seek and read small ranges (tags at the start or end of a
//     file) without reading the whole file.
package fs
