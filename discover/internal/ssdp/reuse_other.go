//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package ssdp

import (
	"errors"
	"syscall"
)

// reuseControl is not implemented here, so the listener cannot share the
// port and the backend relies on periodic searches.
func reuseControl(_, _ string, _ syscall.RawConn) error {
	return errors.New("ssdp: shared listening is not supported on this platform")
}
