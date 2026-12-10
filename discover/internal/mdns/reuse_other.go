//go:build !unix

package mdns

import (
	"context"
	"errors"
	"net"
)

// listenUDP opens a UDP socket on addr. Address reuse is not implemented on
// this platform, so binding port 5353 is refused and the backend keeps its
// periodic one-shot queries.
func listenUDP(network, addr string, reuse bool) (*net.UDPConn, error) {
	if reuse {
		return nil, errors.New("mdns: shared port 5353 is not supported on this platform")
	}
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}
