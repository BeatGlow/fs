//go:build unix

package fs

import (
	"os"
	"syscall"
)

// openFlags opens without blocking, so that a named pipe without a writer
// does not hang Open before the type check.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK
