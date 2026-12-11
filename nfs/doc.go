// Package nfs implements a Network File System client.
//
// The client is read-only and implements [io/fs.FS].
//
// [Dial] connects to the server in an nfs:// URL and mounts its export; the
// returned [*FS] serves [io/fs] paths relative to that export. The package
// speaks NFSv4 and is registered with the [github.com/BeatGlow/fs] registry as
// "nfs", so [github.com/BeatGlow/fs.Open](ctx, "nfs://host/export/dir") works
// after importing this package.
//
// # Paths and symlinks
//
// Names follow [io/fs.ValidPath]: slash-separated, no leading slash, no "."
// or ".." elements. The client resolves symlinks itself with READLINK and
// keeps the result inside the export (or inside the [FS.Sub] view): a link
// that points above the root, or to an absolute path outside the export
// path, fails with an error matching [io/fs.ErrInvalid]. An absolute target
// that starts with the export path is taken relative to the export root. A
// chain longer than 40 links also fails with [io/fs.ErrInvalid].
//
// # Errors
//
// Failures are [*io/fs.PathError] values. When the server answered with an
// NFS status the wrapped error is an [*Error], which unwraps to the
// matching [io/fs] sentinel ([io/fs.ErrNotExist], [io/fs.ErrPermission],
// [io/fs.ErrInvalid] or [io/fs.ErrExist]) when there is one. After
// [FS.Close] every call fails with [io/fs.ErrClosed].
//
// # URLs
//
// [Dial] and the registered opener accept
//
//	nfs://host[:port]/export/path?vers=4.1,4.0&uid=1000&gid=1000&timeout=10s&rsize=65536
//
// Every [Options] field with a url tag has a query parameter of that name:
// vers, uid, gid, gids, anonymous, dialtimeout, timeout, retrytimeout,
// maxopen, maxinflight, rsize, maxrecord, maxreadfile, readahead and
// privilegedport. Durations use [time.ParseDuration] syntax. Unknown and
// repeated parameters are errors.
//
// The default port is 2049. The whole URL path is the export, so
// nfs://host/srv/data mounts /srv/data. To mount an export and open a
// directory inside it, name the export with the export parameter: in
// nfs://host/projects/x?export=/srv/data the path /projects/x is a
// directory inside /srv/data.
//
// # Contexts
//
// [FS] and [File] implement the context-aware interfaces of package
// [github.com/BeatGlow/fs]. Every operation has a Context variant (OpenContext,
// StatContext, ReadDirContext, ReadFileContext on the [FS]; ReadContext,
// ReadAtContext, SeekContext, ReadDirContext on a [File]), and the plain
// method is the same call with a nil context. A context that ends
// interrupts the call in flight; [FS.Close] interrupts all calls. Each
// protocol call also runs under [Options.CallTimeout].
//
// # Concurrency
//
// An [*FS] and its [*File] values are safe for concurrent use. Files
// share the connection; at most [Options.MaxOpenFiles] regular files are
// open at once and further opens wait for a slot.
package nfs
