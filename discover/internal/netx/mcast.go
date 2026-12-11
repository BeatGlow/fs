package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// OpenSender opens a UDP socket on local and an ephemeral port that sends
// multicast out of ifi with a TTL or hop limit of hops and without looping
// its own packets back. local picks the family.
func OpenSender(ifi *net.Interface, local netip.Addr, hops int) (*net.UDPConn, error) {
	network := "udp4"
	if local.Is6() {
		network = "udp6"
	}
	c, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return nil, err
	}
	if local.Is6() {
		pc := ipv6.NewPacketConn(c)
		err = errors.Join(pc.SetMulticastInterface(ifi), pc.SetMulticastHopLimit(hops), pc.SetMulticastLoopback(false))
	} else {
		pc := ipv4.NewPacketConn(c)
		err = errors.Join(pc.SetMulticastInterface(ifi), pc.SetMulticastTTL(hops), pc.SetMulticastLoopback(false))
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// ListenGroup binds port, shared with other programs on the host (see
// ListenShared), and joins group on every interface in ifs that has an
// address of the group's family (IPv4, or link-local IPv6). It fails when no
// interface could join.
func ListenGroup(ctx context.Context, ifs []Iface, group netip.Addr, port uint16) (*net.UDPConn, error) {
	network := "udp4"
	if group.Is6() {
		network = "udp6"
	}
	c, err := ListenShared(ctx, network, fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}
	joined := 0
	for _, in := range ifs {
		v4, v6 := in.FirstAddrs()
		gaddr := &net.UDPAddr{IP: group.AsSlice()}
		switch {
		case group.Is6() && v6.IsValid():
			if ipv6.NewPacketConn(c).JoinGroup(in.Ifi, gaddr) == nil {
				joined++
			}
		case group.Is4() && v4.IsValid():
			if ipv4.NewPacketConn(c).JoinGroup(in.Ifi, gaddr) == nil {
				joined++
			}
		}
	}
	if joined == 0 {
		_ = c.Close()
		return nil, fmt.Errorf("netx: no interface joined %v", group)
	}
	return c, nil
}

// ListenShared binds a UDP socket on addr with SO_REUSEADDR and SO_REUSEPORT,
// so that a port such as 5353 or 1900 can be shared with the system's own
// responder. Where the platform has no SO_REUSEPORT it fails with
// [ErrShareUnsupported].
func ListenShared(ctx context.Context, network, addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: reuseControl}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil //nolint:forcetypeassert // ListenPacket on a udp network returns a *UDPConn
}

// ErrShareUnsupported is returned by [ListenShared] where binding a port that
// other programs also use is not implemented.
var ErrShareUnsupported = errors.New("netx: sharing a UDP port is not supported on this platform")
