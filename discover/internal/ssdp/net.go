package ssdp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/BeatGlow/fs/discover/internal/netx"
	"github.com/BeatGlow/fs/internal/logx"
)

const ssdpPort = 1900

var (
	group4 = netip.MustParseAddr("239.255.255.250")
	group6 = netip.MustParseAddr("ff02::c")
)

// multicastHops is the TTL and hop limit of the probes, which keeps them
// on the local network and the next hop.
const multicastHops = 2

// listInterfaces reads the system's interfaces; tests replace it.
var listInterfaces = netx.Interfaces

// systemEndpoints opens one search socket per interface and family and,
// with Notify, one shared listener per family on port 1900.
func (b *Backend) systemEndpoints(ctx context.Context) ([]Endpoint, error) {
	all, err := listInterfaces()
	if err != nil {
		return nil, fmt.Errorf("ssdp: list interfaces: %w", err)
	}
	ifs := netx.Select(all, b.o.Interfaces, net.FlagMulticast, b.o.VirtualInterfaces)
	for _, in := range netx.Skipped(all, b.o.Interfaces, net.FlagMulticast, b.o.VirtualInterfaces) {
		b.o.Log.Debug(ctx, "ssdp: skipping virtual interface", slog.String(logx.KeyInterface, in.Ifi.Name))
	}
	var eps []Endpoint
	var errs []error
	for _, in := range ifs {
		v4, v6 := in.FirstAddrs()
		if v4.IsValid() && !b.o.NoIPv4 {
			if c, err := netx.OpenSender(in.Ifi, v4, multicastHops); err != nil {
				errs = append(errs, err)
			} else {
				eps = append(eps, Endpoint{Conn: c, Iface: in.Ifi.Name, Dests: []netip.AddrPort{netip.AddrPortFrom(group4, ssdpPort)}})
			}
		}
		if v6.IsValid() && !b.o.NoIPv6 {
			if c, err := netx.OpenSender(in.Ifi, v6, multicastHops); err != nil {
				errs = append(errs, err)
			} else {
				eps = append(eps, Endpoint{Conn: c, Iface: in.Ifi.Name, Dests: []netip.AddrPort{netip.AddrPortFrom(group6.WithZone(in.Ifi.Name), ssdpPort)}})
			}
		}
	}
	if b.o.Notify {
		namer := netx.IfaceNamer(ifs)
		for _, g := range []netip.Addr{group4, group6} {
			if (g.Is4() && b.o.NoIPv4) || (g.Is6() && b.o.NoIPv6) {
				continue
			}
			c, err := netx.ListenGroup(ctx, ifs, g, ssdpPort)
			if err != nil {
				b.o.Log.Debug(ctx, "ssdp listener unavailable", errAttr(err))
				continue
			}
			eps = append(eps, Endpoint{Conn: c, IfaceOf: namer})
		}
	}
	if len(eps) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("ssdp: open sockets: %w", errors.Join(errs...))
	}
	return eps, nil
}
