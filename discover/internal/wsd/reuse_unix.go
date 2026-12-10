//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package wsd

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// reuseControl lets the listener share port 3702 with other WS-Discovery users on
// the host.
func reuseControl(_, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		s := int(fd) //nolint:gosec // file descriptors fit in int
		serr = unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		if serr == nil {
			serr = unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}
	})
	if err != nil {
		return err
	}
	return serr
}
