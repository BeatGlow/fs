//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package wsd

import (
	"errors"
	"syscall"
)

// reuseControl is not implemented here, so the listener cannot share the
// port and the backend relies on periodic searches.
func reuseControl(_, _ string, _ syscall.RawConn) error {
	return errors.New("wsd: shared listening is not supported on this platform")
}
