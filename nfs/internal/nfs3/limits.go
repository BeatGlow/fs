package nfs3

// Limits on what a client accepts from a server. The XDR sources declare
// only some of them (the 64 byte file handle, the MOUNT path and name
// lengths); the rest protect the caller from a server that sends oversized
// or endless data. Reply decoders reject a violation with [ErrBadReply] or
// an error wrapping xdr.ErrTooLarge.
const (
	// MaxHandle is the largest file handle: NFS3_FHSIZE (RFC 1813 section
	// 2.5).
	MaxHandle = NFS3_FHSIZE

	// MaxNameLen is the longest file name in a directory entry or LOOKUP,
	// and the longest MOUNT group name (MNTNAMLEN). RFC 1813 leaves file
	// names unbounded (filename3<>) and lets the server report
	// NFS3ERR_NAMETOOLONG; 255 bytes is NAME_MAX on every file system the
	// client targets.
	MaxNameLen = 255

	// MaxLinkLen is the longest symbolic link target accepted from
	// READLINK. nfspath3 is unbounded on the wire.
	MaxLinkLen = 4096

	// MaxDirEntries is the most entries accepted in one READDIR or
	// READDIRPLUS reply. The requested byte count bounds a reply tighter
	// (an entry takes at least 24 bytes), so this only matters for counts
	// over about 1.5 MiB.
	MaxDirEntries = 1 << 16

	// MaxAuthFlavors is the most authentication flavors accepted in a MNT
	// reply. RFC 1813 appendix I leaves the list unbounded.
	MaxAuthFlavors = 32

	// MaxExports is the most exports accepted in an EXPORT reply.
	MaxExports = 1024

	// MaxExportGroups is the most group names accepted for one export.
	MaxExportGroups = 256

	// MaxTotalGroups is the most group names accepted in one EXPORT reply,
	// over all exports.
	MaxTotalGroups = 4096

	// MaxArgBytes is the longest opaque or string the server-side
	// [DecodeArgs] accepts in call arguments, which is also the longest path
	// of a MOUNT call.
	MaxArgBytes = MNTPATHLEN
)
