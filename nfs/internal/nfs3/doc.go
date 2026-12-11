// Package nfs3 is the wire layer of the NFSv3 client: the XDR types of NFS
// version 3, MOUNT version 3 and the portmapper version 2, and one typed
// function for each procedure that a read-only client uses. It also has what
// a test server needs to decode calls and encode results.
//
// The protocols are:
//
//   - NFS version 3, program 100003: RFC 1813 section 3 (procedures) and
//     section 2.5 (basic data types).
//   - MOUNT version 3, program 100005: RFC 1813 appendix I, which gives the
//     root file handle of an export.
//   - Port mapper version 2, program 100000: RFC 1833 section 3, which gives
//     the port of the other two.
//
// # Generated types
//
// zz_generated.go comes from nfs3_prot.x, mount3_prot.x and portmap_prot.x
// in docs/nfs/xdr, plus nfs3_consts.x, which declares the NFS3_FHSIZE
// constants that RFC 1813 only lists in a table, and the result of EXPORT.
// Run go generate to refresh it. Only the types reachable from roots.txt are
// generated. Names follow package xdrgen: nfs_fh3 is NfsFh3, GETATTR3args
// stays as it is, and fields lose the prefix their struct shares.
//
// # Client functions
//
// [Null], [Getattr], [Lookup], [Access], [Readlink], [Read], [Readdir],
// [Readdirplus], [Fsstat], [Fsinfo] and [Pathconf] take a [sunrpc.Client] for
// program NFS_PROGRAM version NFS_V3. [MountNull], [Mnt], [Umnt] and
// [ExportList] take one for MOUNT_PROGRAM version MOUNT_V3, and
// [PortmapNull] and [Getport] one for PMAP_PROG version PMAP_VERS. A server
// that answers with an NFS status other than NFS3_OK gives an [*Error]; a
// refused MNT gives a [*MountError].
//
// Servers are untrusted. The functions whose results hold data of variable
// length decode it with the limits in limits.go: READ data is at most the
// count asked for, READDIR and READDIRPLUS replies are at most twice the
// requested count plus 4 KiB (servers differ in what they count), with names of at most [MaxNameLen] bytes and at most
// [MaxDirEntries] entries, READLINK targets are at most [MaxLinkLen] bytes,
// file handles are at most [MaxHandle] bytes and non-empty, and the lists of
// MNT and EXPORT are bounded. A reply that breaks a limit is an error, not a
// partial result.
//
// # Server side
//
// [DecodeArgs] decodes the arguments of a call and [EncodeResult] encodes a
// result. The generated result types are used as they are, with helpers for
// the awkward ones: [DirPage.ReaddirRes] and [DirPage.ReaddirplusRes] build
// directory listings, [MntRes] and [ExportRes] the MOUNT replies, [PortRes]
// the GETPORT reply, [ErrorResult] a failure of any NFS procedure, and
// [PostAttr] a post_op_attr.
//
// # Write operations
//
// RFC 1813 defines write procedures too. They are not generated, because no
// root reaches them, and nothing here calls them.
package nfs3
