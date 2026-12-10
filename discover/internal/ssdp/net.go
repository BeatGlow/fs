package ssdp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const ssdpPort = 1900

var (
	group4 = netip.MustParseAddr("239.255.255.250")
	group6 = netip.MustParseAddr("ff02::c")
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

// usable selects the interfaces to use: up, multicast-capable, not
// loopback, and in o.Interfaces when that is set.
func usable(all []ifaceInfo, names []string) []ifaceInfo {
	var out []ifaceInfo
	for _, in := range all {
		f := in.ifi.Flags
		if f&net.FlagUp == 0 || f&net.FlagMulticast == 0 || f&net.FlagLoopback != 0 {
			continue
		}
		if len(names) > 0 && !slices.Contains(names, in.ifi.Name) {
			continue
		}
		out = append(out, in)
	}
	return out
}

// pickAddrs returns the first IPv4 address and the first IPv6 link-local
// address of an interface.
func (in ifaceInfo) pickAddrs() (v4, v6 netip.Addr) {
	for _, p := range in.addrs {
		a := p.Addr()
		switch {
		case a.Is4() && !v4.IsValid():
			v4 = a
		case a.Is6() && !v6.IsValid() && a.IsLinkLocalUnicast():
			v6 = a.WithZone(in.ifi.Name)
		}
	}
	return v4, v6
}

// ifaceNamer returns a function that maps a source address to the name of
// the interface whose subnet holds it.
func ifaceNamer(all []ifaceInfo) func(netip.Addr) string {
	return func(a netip.Addr) string {
		for _, in := range all {
			for _, p := range in.addrs {
				if p.Contains(a.WithZone("")) {
					return in.ifi.Name
				}
			}
		}
		return ""
	}
}

// systemEndpoints opens one search socket per interface and family and,
// with Notify, one shared listener per family on port 1900.
func (b *Backend) systemEndpoints(ctx context.Context) ([]Endpoint, error) {
	all, err := listInterfaces()
	if err != nil {
		return nil, fmt.Errorf("ssdp: list interfaces: %w", err)
	}
	ifs := usable(all, b.o.Interfaces)
	var eps []Endpoint
	var errs []error
	for _, in := range ifs {
		v4, v6 := in.pickAddrs()
		if v4.IsValid() && !b.o.NoIPv4 {
			ep, err := openSearch4(in, v4)
			if err != nil {
				errs = append(errs, err)
			} else {
				eps = append(eps, ep)
			}
		}
		if v6.IsValid() && !b.o.NoIPv6 {
			ep, err := openSearch6(in, v6)
			if err != nil {
				errs = append(errs, err)
			} else {
				eps = append(eps, ep)
			}
		}
	}
	if b.o.Notify {
		namer := ifaceNamer(ifs)
		if !b.o.NoIPv4 {
			if ep, err := openListener4(ctx, ifs, namer); err == nil {
				eps = append(eps, ep)
			} else {
				b.o.Log.Debug(ctx, "ssdp listener unavailable", errAttr(err))
			}
		}
		if !b.o.NoIPv6 {
			if ep, err := openListener6(ctx, ifs, namer); err == nil {
				eps = append(eps, ep)
			} else {
				b.o.Log.Debug(ctx, "ssdp listener unavailable", errAttr(err))
			}
		}
	}
	if len(eps) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("ssdp: open sockets: %w", errors.Join(errs...))
	}
	return eps, nil
}

func openSearch4(in ifaceInfo, local netip.Addr) (Endpoint, error) {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return Endpoint{}, err
	}
	pc := ipv4.NewPacketConn(c)
	if err := errors.Join(pc.SetMulticastInterface(in.ifi), pc.SetMulticastTTL(2), pc.SetMulticastLoopback(false)); err != nil {
		_ = c.Close()
		return Endpoint{}, err
	}
	return Endpoint{Conn: c, Iface: in.ifi.Name, Dests: []netip.AddrPort{netip.AddrPortFrom(group4, ssdpPort)}}, nil
}

func openSearch6(in ifaceInfo, local netip.Addr) (Endpoint, error) {
	c, err := net.ListenUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return Endpoint{}, err
	}
	pc := ipv6.NewPacketConn(c)
	if err := errors.Join(pc.SetMulticastInterface(in.ifi), pc.SetMulticastHopLimit(2), pc.SetMulticastLoopback(false)); err != nil {
		_ = c.Close()
		return Endpoint{}, err
	}
	dest := netip.AddrPortFrom(group6.WithZone(in.ifi.Name), ssdpPort)
	return Endpoint{Conn: c, Iface: in.ifi.Name, Dests: []netip.AddrPort{dest}}, nil
}

func listen(ctx context.Context, network string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: reuseControl}
	pc, err := lc.ListenPacket(ctx, network, fmt.Sprintf(":%d", ssdpPort))
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func openListener4(ctx context.Context, ifs []ifaceInfo, namer func(netip.Addr) string) (Endpoint, error) {
	c, err := listen(ctx, "udp4")
	if err != nil {
		return Endpoint{}, err
	}
	pc := ipv4.NewPacketConn(c)
	joined := 0
	for _, in := range ifs {
		if v4, _ := in.pickAddrs(); v4.IsValid() && pc.JoinGroup(in.ifi, &net.UDPAddr{IP: group4.AsSlice()}) == nil {
			joined++
		}
	}
	if joined == 0 {
		_ = c.Close()
		return Endpoint{}, errors.New("ssdp: no interface joined the IPv4 group")
	}
	return Endpoint{Conn: c, IfaceOf: namer}, nil
}

func openListener6(ctx context.Context, ifs []ifaceInfo, namer func(netip.Addr) string) (Endpoint, error) {
	c, err := listen(ctx, "udp6")
	if err != nil {
		return Endpoint{}, err
	}
	pc := ipv6.NewPacketConn(c)
	joined := 0
	for _, in := range ifs {
		if _, v6 := in.pickAddrs(); v6.IsValid() && pc.JoinGroup(in.ifi, &net.UDPAddr{IP: group6.AsSlice()}) == nil {
			joined++
		}
	}
	if joined == 0 {
		_ = c.Close()
		return Endpoint{}, errors.New("ssdp: no interface joined the IPv6 group")
	}
	return Endpoint{Conn: c, IfaceOf: namer}, nil
}
