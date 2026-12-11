// Package wire implements the SMB wire format.
//
// It encodes SMB2 requests and decodes SMB2 responses (MS-SMB2 section 2.2):
// the packet and transform headers, the commands of the read-only operation
// set, negotiate contexts, the file and file system information classes of
// MS-FSCC, FILETIME values and NTSTATUS codes.
//
// All integers are little-endian. Every decoder checks offsets and lengths
// against the frame before it reads or allocates.
package wire
