package nfs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// Source ports tried by [Options.PrivilegedPort], highest first. 600 is where
// the BSDs start their reserved range for the same purpose.
const (
	privilegedPortHigh = 1023
	privilegedPortLow  = 600
)

// privilegedPortDialer connects from a source port in [low, high]. The zero
// value uses the default range and a [net.Dialer].
type privilegedPortDialer struct {
	low, high int

	// dialFrom connects from local port port; nil means a [net.Dialer].
	dialFrom func(ctx context.Context, port int, network, addr string) (net.Conn, error)
}

func dialFromPort(ctx context.Context, port int, network, addr string) (net.Conn, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{Port: port}}
	return d.DialContext(ctx, network, addr)
}

// dial tries each port from high to low. A port that is taken, including
// one still in TIME_WAIT from an earlier connection to the same server, is
// skipped. A permission error ends the search: no port in the range will do.
func (d privilegedPortDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	low, high := d.low, d.high
	if low == 0 && high == 0 {
		low, high = privilegedPortLow, privilegedPortHigh
	}
	dialFrom := d.dialFrom
	if dialFrom == nil {
		dialFrom = dialFromPort
	}
	var last error
	for port := high; port >= low; port-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := dialFrom(ctx, port, network, addr)
		switch {
		case err == nil:
			return conn, nil
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return nil, fmt.Errorf("nfs: binding privileged source port %d needs privileges (root or CAP_NET_BIND_SERVICE): %w", port, err)
		case errors.Is(err, syscall.EADDRINUSE), errors.Is(err, syscall.EADDRNOTAVAIL):
			last = err
		default:
			return nil, err
		}
	}
	return nil, fmt.Errorf("nfs: no free privileged source port in %d-%d: %w", low, high, last)
}
