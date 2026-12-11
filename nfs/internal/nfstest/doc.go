// Package nfstest implements an in-process NFS server for tests.
//
// It serves any [io/fs.FS], usually a [testing/fstest.MapFS], to the NFS
// client's unit tests over TCP on a loopback port or over [net.Pipe], and it
// speaks NFSv4.0, 4.1 and 4.2 read-only. With Options.V3 it also speaks NFSv3,
// MOUNT version 3 and portmapper version 2 on the same listener.
//
// The server is written from RFC 5531, RFC 7530, RFC 8881 and RFC 7862 only.
// It is a test double and not a conforming server: it enforces the rules a
// client has to follow and ignores the rest.
//
// # Usage
//
//	srv := nfstest.NewServer(t, fstest.MapFS{"a.txt": {Data: []byte("hi")}}, nil)
//	conn, err := srv.Dial() // or net.Dial("tcp", srv.Addr())
//	client := sunrpc.NewClient(conn, sunrpc.Config{Prog: 100003, Vers: 4})
//
// Change the [io/fs.FS] only inside [Server.Update]. Set Options.Faults to a
// [Faults] value to inject failures, and Options.Memory with
// testing/synctest to run on a fake clock without sockets.
//
// # Namespace
//
// The export appears at Options.Export (default "/export") below a
// pseudo-fs root, as it does on a server that exports several trees. The
// pseudo-fs and the export have different fsid values, so a client can see
// the mount point crossing. Filehandles are 16 opaque bytes that stay the
// same for a path for the life of the server. A handle the server never
// issued is NFS4ERR_STALE, a malformed one is NFS4ERR_BADHANDLE, and the
// handle of an object that has left the [io/fs.FS] is NFS4ERR_STALE.
//
// Symlinks come from [io/fs.ReadLinkFS]. A [testing/fstest.MapFS] entry with
// mode [io/fs.ModeSymlink] and the target as data is one. The server never
// follows a symlink itself.
//
// Permission bits decide ACCESS, READ and OPEN. A file with mode 0 (the
// MapFS default) behaves as 0644, and a directory as 0755. A file with a
// nonzero mode and no read bit gives NFS4ERR_ACCESS.
//
// # Operations
//
// NFSv4.0: PUTROOTFH, PUTPUBFH, PUTFH, GETFH, SAVEFH, RESTOREFH, LOOKUP,
// LOOKUPP, GETATTR, ACCESS, READ, READDIR, READLINK, SECINFO, SETCLIENTID,
// SETCLIENTID_CONFIRM, RENEW, OPEN (CLAIM_NULL, share access READ),
// OPEN_CONFIRM, CLOSE and RELEASE_LOCKOWNER.
//
// NFSv4.1 adds EXCHANGE_ID, CREATE_SESSION, SEQUENCE, DESTROY_SESSION,
// DESTROY_CLIENTID, RECLAIM_COMPLETE, BIND_CONN_TO_SESSION, SECINFO_NO_NAME,
// TEST_STATEID, FREE_STATEID and OPEN with CLAIM_FH. SETCLIENTID,
// SETCLIENTID_CONFIRM, OPEN_CONFIRM, RENEW and RELEASE_LOCKOWNER answer
// NFS4ERR_NOTSUPP there. NFSv4.2 adds READ_PLUS and SEEK; zero runs of 512
// bytes or more count as holes, since an [io/fs.FS] has no sparse files.
//
// Write operations (WRITE, CREATE, REMOVE, RENAME, LINK, SETATTR, COMMIT,
// ALLOCATE, DEALLOCATE, COPY, CLONE, WRITE_SAME) and OPEN with write access
// or OPEN4_CREATE answer NFS4ERR_ROFS. Every other defined operation answers
// NFS4ERR_NOTSUPP. An opcode that is not defined, or not defined in the
// minor version of the COMPOUND, answers NFS4ERR_OP_ILLEGAL.
//
// # NFSv3
//
// Options.V3 turns on NFS version 3 (RFC 1813), MOUNT version 3 and
// portmapper version 2 (RFC 1833). One listener serves all programs and the
// server picks by program number. NFSv3 shares the namespace and the file
// handles of NFSv4, and errors map to the matching NFS3ERR_ status.
//
// NFSv3 procedures: NULL, GETATTR, LOOKUP (with "." and ".."), ACCESS,
// READLINK, READ, READDIR, READDIRPLUS, FSSTAT, FSINFO and PATHCONF. The write
// procedures answer NFS3ERR_ROFS. A directory cookie is the entry index plus
// three, and the cookie verifier hashes the entry names, so a page request
// after the directory changed gets NFS3ERR_BAD_COOKIE. A reply stays within
// the count of READDIR and the maxcount of READDIRPLUS.
//
// MOUNT: MNT returns the handle of the export, or of a directory below it,
// with Options.MountFlavors. A path outside the export is MNT3ERR_NOENT.
// UMNT and UMNTALL do nothing, EXPORT lists the export and DUMP is empty.
//
// Portmapper: GETPORT answers [Server.Port] for MOUNT version 3 and for the
// NFS versions served, over TCP, and 0 for anything else. NULL and GETPORT are
// the only procedures. A test sets the client's portmapper address to
// [Server.Addr].
//
// NFS answers an unsupported version with PROG_MISMATCH and the range it
// serves, and an unknown program with PROG_UNAVAIL. Options.NoV4,
// NoReaddirplus and NoMountV3 take features away for fallback tests.
//
// [Faults.FailProc], [Faults.JukeboxProc], [Faults.DropProc] and
// [Faults.StallProc] name a procedure as "v3:READ", "mount:MNT" or
// "pmap:GETPORT". [Stats.Calls] counts calls under the same names.
//
// # Compounds
//
// A COMPOUND stops at the first operation that fails; the result array holds
// the results up to and including it. The tag is echoed. An unsupported
// minor version gives NFS4ERR_MINOR_VERS_MISMATCH with no results. An
// operation whose arguments do not decode gives NFS4ERR_BADXDR for that
// operation, and a call whose framing is broken gets the RPC reply
// GARBAGE_ARGS.
//
// # Leases
//
// A client's lease is renewed by RENEW, by any operation that uses one of
// its stateids (4.0) and by SEQUENCE (4.1 and later). A lease that runs out
// drops the client's opens and sessions. The server then answers
// NFS4ERR_EXPIRED to the old client ID and stateids in 4.0 and
// NFS4ERR_BADSESSION to the old session in 4.1 and later, and the client
// has to start over. Lapses are noticed when the next COMPOUND arrives, so
// the server needs no timers. [Options.Clock] replaces the time source.
//
// # Concurrency
//
// A [Server] is safe for concurrent use. One goroutine serves each
// connection, and one lock serializes COMPOUND execution, so the results
// are deterministic. Close stops every goroutine and waits for it.
package nfstest
