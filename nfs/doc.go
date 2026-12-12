// Package nfs implements a Network File System client.
//
// The client is read-only and implements [io/fs.FS].
//
// [Dial] connects to the server in an nfs:// URL and mounts its export; the
// returned [*FS] serves [io/fs] paths relative to that export. The package
// speaks NFSv4.2, 4.1 and 4.0 and NFSv3, and is registered with the
// [github.com/BeatGlow/fs] registry as "nfs", so
// [github.com/BeatGlow/fs.Open](ctx, "nfs://host/export/dir") works after
// importing this package.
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
// maxopen, maxinflight, rsize, maxrecord, maxreadfile, readahead, mountport
// and privilegedport. Durations use [time.ParseDuration] syntax. Unknown and
// repeated parameters are errors.
//
// The default port is 2049. The whole URL path is the export, so
// nfs://host/srv/data mounts /srv/data. To mount an export and open a
// directory inside it, name the export with the export parameter: in
// nfs://host/projects/x?export=/srv/data the path /projects/x is a
// directory inside /srv/data.
//
// On NFSv3 a URL with no export path (nfs://host/) lists the server's
// exports, as an NFSv4 server shows its pseudo-root. See "Server roots" in
// the README at https://github.com/BeatGlow/fs#server-roots.
//
// # Versions
//
// The vers parameter (or [WithVersions]) lists the protocol versions to try,
// most preferred first; the default is "4.2,4.1,4.0,3". [Dial] uses the first
// one the server accepts. A server that rejects a minor version (a minor
// version mismatch or an RPC program mismatch) makes Dial try the next
// entry; any other failure is returned at once.
//
// NFSv4.1 and 4.2 run over a session with a bounded slot table of
// [Options.MaxInFlight] slots and a lease renewed while the client is idle.
// NFSv4.0 uses a client ID with RENEW instead. Security flavors are AUTH_NONE
// ([Options.Anonymous]) and AUTH_SYS.
//
// # NFSv3
//
// NFSv3 needs two more services than NFSv4. The MOUNT protocol turns the
// export path into a file handle, and the portmapper on port 111 tells the
// client where MOUNT listens. [Options.MountPort] (URL parameter mountport)
// names the MOUNT port and skips the portmapper, which suits servers behind
// a firewall or a port mapping that publish only a fixed MOUNT port. The
// NFS service itself is the port of the URL, 2049 by default. Security
// flavors are AUTH_NONE and AUTH_SYS, as for NFSv4.
//
// For the URL path "/", NFSv3 first asks MOUNT for "/". When the server
// refuses, the client reads the export list and serves a read-only
// directory tree built from the export paths: the root lists the first
// component of each export, so an export /srv/data shows as "srv", which
// lists "data". An export is mounted on first use and released by
// [FS.Close]. Entries of the tree report mode 0555 and a file system ID no
// server uses. Export paths that are not absolute and clean are skipped. An
// export nested under another export is left out, because the outer one
// shows its own contents; reach it with its own URL path or the export
// parameter. A server that grants MOUNT of "/" shows its own tree, as
// before. See https://github.com/BeatGlow/fs#server-roots.
//
// NFSv3 has no change attribute, so the version of a file info and the
// detection of a file that changed after it was opened use the ctime
// instead. NFSv3 is stateless: there is no open state, no lease and
// nothing to recover after a server restart. Owners and groups are decimal
// IDs.
//
// # Reads and state
//
// [FS.ReadFile] reads with the anonymous stateid and opens the file with
// OPEN only when the server refuses that. [FS.Open] opens with OPEN, so a
// read uses the open stateid; on 4.0 a handle that did not come from this
// client's LOOKUP or READDIR (no directory and name to open by) reads
// statelessly. When the server loses open state (new client ID, expired
// lease, restart, revoked state), the next read of an open file opens it
// again if its change attribute is unchanged, and otherwise fails with an
// error that matches [io/fs.ErrClosed]. A broken connection is replaced
// within [Options.RetryTimeout]. On 4.2 reads use READ_PLUS and fall back to
// READ when the server lacks it or answers it with no data.
//
// The first read of a file is one READ sized to the request, capped at the
// negotiated read size. From the second sequential read, up to
// [Options.ReadAhead] chunks are kept in flight, never past the size the file
// had when it was opened; a read at another offset or a seek drops them. A
// ReadAt larger than the read size is split into pieces sent concurrently,
// at most [Options.MaxInFlight] at a time. [File.PreferredReadSize] returns
// the negotiated read size.
//
// A directory listing that the server invalidates (NFS4ERR_BAD_COOKIE or
// NFS4ERR_NOT_SAME) restarts from the beginning and skips names already
// returned, at most three times per open directory. Entries that vanish
// between listing and attribute lookup are skipped. File infos
// implement the identity interface of package [github.com/BeatGlow/fs]: the
// file ID is the NFS fileid (prefixed with the fsid when the file is on
// another file system than the export root) and the version is the change
// attribute.
//
// # Views
//
// [FS.Sub] returns a view that shares the connection and confines symlinks
// to its subtree; closing a view does nothing. A URL with the export
// parameter returns a view that owns the connection.
//
// # Servers that require a privileged port
//
// Linux knfsd exports with the default "secure" option (also TrueNAS SCALE
// unless "Allow non-root mount" is set) refuse source ports above 1023 with
// NFS4ERR_PERM. The pseudo-root still lists, so the error appears only
// when a path crosses into the export. [Options.PrivilegedPort] (URL
// parameter privilegedport) dials from 1023 down to 600. macOS lets any
// user bind those ports; Linux and the BSDs need root or
// CAP_NET_BIND_SERVICE. NFSv3 also connects to MOUNT and the portmapper, and
// a server that insists on privileged ports applies the same rule to
// them; the option covers those connections too.
//
// Without the option, the client cannot tell that refusal from other
// permission errors, but it can tell where it happened. A permission refusal
// while entering an export comes back wrapping [ErrInsecurePort] as well as
// [io/fs.ErrPermission]. That is [Dial] for a URL with an export (a LOOKUP on
// the way in for NFSv4; MOUNT, or NFS3ERR_PERM on the export root, for
// NFSv3). For a URL without an export, which opens the server's pseudo-root,
// it is the first path call that crosses from the pseudo-root into an export:
// NFS4ERR_PERM on the LOOKUP of the export (or on the GETFH, GETATTR, OPEN
// or READDIR on the directory that was just entered), as a
// [*io/fs.PathError] around the usual [*Error]. The client recognizes the
// pseudo-root by its fsid: a directory with the same fsid as the root of the
// file system is not inside an export yet. The port is a likely cause, not a
// certain one, since a server that limits an export by client address
// answers the same way. Retry with [WithPrivilegedPort] to find out. A
// permission error from inside an export never wraps ErrInsecurePort.
//
// # Connection state
//
// With [github.com/BeatGlow/fs.WithStateFunc] the file system reports its
// connection: connecting and connected at [Dial], reconnecting while the
// transport redials after a lost connection, connected again when the
// server answers, unreachable when the retry budget ([Options.RetryTimeout])
// runs out, and closed after [FS.Close]. A redial that ends because the
// caller's context ended reports nothing more. A failed [Dial] reports
// unreachable and closed. NFS has no login prompt or host key, so auth-required
// and trust-required are not used: the RPC layer does not map AUTH_ERROR to
// [github.com/BeatGlow/fs.ErrAuth]. Lost server state (a revoked open or an
// expired client ID) is a file error, not a connection state. [FS.Ping]
// sends the NULL procedure and updates the state.
//
// # Layering
//
// Package nfs holds paths, symlink resolution, limits and the [io/fs]
// semantics. It talks to a version-neutral Backend interface in
// nfs/internal/proto. It has two implementations. nfs/internal/v3 serves
// NFSv3 on top of nfs/internal/nfs3, the wire layer for NFS, MOUNT and the
// portmapper. nfs/internal/v4 uses nfs/internal/v4/session for NFSv4.1 and
// 4.2 sessions and nfs/internal/nfs4 for the generated wire types and the COMPOUND builder.
// nfs4 sits on internal/sunrpc (ONC RPC over TCP), which sits on
// internal/xdr; internal/xdrgen generates the nfs4 types from docs/nfs/xdr.
// nfs/internal/nfstest is a fake NFSv4 server for tests. Dependencies point
// downward, and nothing under internal/ imports package nfs.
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
