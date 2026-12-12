// Package fs provides a file system interface and read-only network clients.
//
// The root behaviour of every protocol is summarised in the README's Server
// roots section (https://github.com/BeatGlow/fs#server-roots).
//
// The interface extends [io/fs.FS] with a Type method that names the kind of
// file system, and with context-aware variants of every operation. The clients
// live in the protocol packages, which implement it. Every file system is
// read-only.
//
// The package provides these file systems and helpers:
//   - Any [io/fs.FS] can be adapted with [Wrap], which adds a Type string.
//   - [Union] overlays several file systems in priority order.
//   - [Mount] attaches a file system at a path inside another one.
//   - [OpenRoot] and [Root] open a directory without letting names escape it.
//   - [Memory] is an in-memory file system.
//   - [Sub], [ReadFile], [Stat] and similar functions mirror [io/fs].
//
// [Open] opens file systems by URI scheme through a global registry:
//
//	// Built-in kinds: "file" (Root) and "memory" (Memory)
//	fsys, err := fs.Open(ctx, "file:///srv/data")
//
// Protocol packages such as [github.com/BeatGlow/fs/nfs] register their kinds
// when imported. Another package can add a kind the same way:
//
//	fs.Register("ftp", func(ctx context.Context, u *url.URL) (fs.FS, error) {
//		return dialFTP(ctx, u)
//	})
//	ftp, err := fs.Open(ctx, "ftp://server/pub")
//
// # Contexts
//
// [FS] and [File] have a Context variant of every operation: OpenContext,
// StatContext, ReadDirContext and ReadFileContext on an FS, and ReadContext,
// ReadAtContext, SeekContext and ReadDirContext on a File. The plain [io/fs]
// and io methods (Open, Read, ReadAt, Seek, ReadDir and so on) call the Context
// variant with a nil context, so every FS and File here also satisfies the
// standard interfaces. A nil context is valid everywhere and means no
// cancellation and no deadline. When a context is done, a Context method
// returns a [*PathError] that wraps ctx.Err().
//
// [NewReader] binds a context to a File so that code written for [io.Reader],
// [io.ReaderAt], [io.Seeker] and [io.WriterTo], such as [io.Copy] or a tag
// parser, can be cancelled:
//
//	r := fs.NewReader(ctx, f)
//	_, err := io.Copy(dst, r)
//
// [WithTimeout] gives every call that has no context of its own a deadline.
// [Wrap] adapts a plain [io/fs.FS]; it checks the context before each call but
// cannot interrupt a call that has started.
//
// # Network use
//
// Network file systems implement three optional contracts that help long
// scans and media playback:
//
//   - Cancellation: the Context methods above. File systems that talk to a
//     server interrupt calls that are in flight when the context ends.
//   - Incremental indexing: [FileInfo] values (including DirEntry.Info, which
//     costs no extra round trip on network file systems) may implement
//     [IdentityInfo]; [FileID] and [Version] give a stable identity and a
//     change token.
//   - Efficient reads: regular files implement [io.ReaderAt] and
//     [io.Seeker], so players can seek and read small ranges (tags at the
//     start or end of a file) without reading the whole file.
package fs
