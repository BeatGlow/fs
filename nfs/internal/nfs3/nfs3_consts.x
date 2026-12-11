/*
 * Constants that nfs3_prot.x uses but RFC 1813 only gives in a table
 * (section 2.5, "Basic Data Types"), plus the program and version numbers.
 * The numbers are those of docs/nfs/v3/rfc1813.txt.
 */
const NFS3_FHSIZE = 64;
const NFS3_COOKIEVERFSIZE = 8;
const NFS3_CREATEVERFSIZE = 8;
const NFS3_WRITEVERFSIZE = 8;

/*
 * The result of MOUNTPROC3_EXPORT is RFC 1813's "exports", an optional
 * exportnode: a bool followed by the node when it is true. A typedef of an
 * optional cannot be generated, so this struct has the same encoding.
 */
struct export3res {
	exportnode *exports;
};
