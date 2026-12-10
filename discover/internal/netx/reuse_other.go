//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package netx

import "syscall"

// reuseControl refuses the bind: this platform has no SO_REUSEPORT.
func reuseControl(_, _ string, _ syscall.RawConn) error { return ErrShareUnsupported }
