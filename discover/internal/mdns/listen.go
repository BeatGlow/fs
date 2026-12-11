package mdns

import (
	"context"
	"net"

	"github.com/BeatGlow/fs/discover/internal/netx"
)

// listenUDP opens a UDP socket on addr. With reuse it shares the port with
// the system responder; where the platform cannot share a port that fails
// with [netx.ErrShareUnsupported], and the backend keeps its periodic one-shot
// queries.
func listenUDP(network, addr string, reuse bool) (*net.UDPConn, error) {
	if reuse {
		return netx.ListenShared(context.Background(), network, addr)
	}
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil //nolint:forcetypeassert // ListenPacket on a udp network returns a *UDPConn
}
