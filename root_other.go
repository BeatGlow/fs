//go:build !unix

package fs

import "os"

// openFlags is plain O_RDONLY where there is no portable non-blocking open.
const openFlags = os.O_RDONLY
