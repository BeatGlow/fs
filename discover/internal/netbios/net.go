package netbios

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/BeatGlow/fs/discover/internal/netx"
	"github.com/BeatGlow/fs/internal/logx"
)

// listInterfaces reads the system's interfaces; tests replace it.
var listInterfaces = netx.Interfaces

// broadcastOf returns the directed broadcast address of the IPv4 network p.
func broadcastOf(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])|^uint32(0)>>p.Bits())
	return netip.AddrFrom4(a)
}

// pickNet returns the first IPv4 network of an interface that has a
// broadcast address (a prefix shorter than /31).
func pickNet(in netx.Iface) (netip.Prefix, bool) {
	for _, p := range in.Prefixes {
		if p.Addr().Is4() && p.Bits() > 0 && p.Bits() < 31 {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// systemEndpoints opens one socket per IPv4 interface, bound to the
// interface address and an ephemeral port.
func (b *Backend) systemEndpoints(ctx context.Context) ([]Endpoint, error) {
	all, err := listInterfaces()
	if err != nil {
		return nil, fmt.Errorf("netbios: list interfaces: %w", err)
	}
	for _, in := range netx.Skipped(all, b.o.Interfaces, net.FlagBroadcast, b.o.VirtualInterfaces) {
		b.o.Log.Debug(ctx, "netbios: skipping virtual interface", slog.String(logx.KeyInterface, in.Ifi.Name))
	}
	var eps []Endpoint
	var errs []error
	for _, in := range netx.Select(all, b.o.Interfaces, net.FlagBroadcast, b.o.VirtualInterfaces) {
		p, ok := pickNet(in)
		if !ok {
			continue
		}
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.Addr(), 0)))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		eps = append(eps, Endpoint{
			Conn:   c,
			Iface:  in.Ifi.Name,
			Dests:  []netip.AddrPort{netip.AddrPortFrom(broadcastOf(p), nbnsPort)},
			Subnet: p.Masked(),
		})
	}
	if len(eps) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("netbios: open sockets: %w", errors.Join(errs...))
	}
	return eps, nil
}
