package netbios

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
)

// ifaceInfo is the part of net.Interface that endpoint planning needs.
type ifaceInfo struct {
	ifi   *net.Interface
	addrs []netip.Prefix
}

// listInterfaces reads the system's interfaces; tests replace it.
var listInterfaces = func() ([]ifaceInfo, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]ifaceInfo, 0, len(all))
	for i := range all {
		addrs, err := all[i].Addrs()
		if err != nil {
			continue
		}
		info := ifaceInfo{ifi: &all[i]}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				info.addrs = append(info.addrs, p)
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// usable selects the interfaces to use: up, broadcast-capable, not
// loopback, and in o.Interfaces when that is set.
func usable(all []ifaceInfo, names []string) []ifaceInfo {
	var out []ifaceInfo
	for _, in := range all {
		f := in.ifi.Flags
		if f&net.FlagUp == 0 || f&net.FlagBroadcast == 0 || f&net.FlagLoopback != 0 {
			continue
		}
		if len(names) > 0 && !slices.Contains(names, in.ifi.Name) {
			continue
		}
		out = append(out, in)
	}
	return out
}

// broadcastOf returns the directed broadcast address of the IPv4 network p.
func broadcastOf(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])|^uint32(0)>>p.Bits())
	return netip.AddrFrom4(a)
}

// pickNet returns the first IPv4 network of an interface that has a
// broadcast address (a prefix shorter than /31).
func (in ifaceInfo) pickNet() (netip.Prefix, bool) {
	for _, p := range in.addrs {
		if p.Addr().Is4() && p.Bits() > 0 && p.Bits() < 31 {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// systemEndpoints opens one socket per IPv4 interface, bound to the
// interface address and an ephemeral port.
func (b *Backend) systemEndpoints(_ context.Context) ([]Endpoint, error) {
	all, err := listInterfaces()
	if err != nil {
		return nil, fmt.Errorf("netbios: list interfaces: %w", err)
	}
	var eps []Endpoint
	var errs []error
	for _, in := range usable(all, b.o.Interfaces) {
		p, ok := in.pickNet()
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
			Iface:  in.ifi.Name,
			Dests:  []netip.AddrPort{netip.AddrPortFrom(broadcastOf(p), nbnsPort)},
			Subnet: p.Masked(),
		})
	}
	if len(eps) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("netbios: open sockets: %w", errors.Join(errs...))
	}
	return eps, nil
}
