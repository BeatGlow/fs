package netx

import (
	"net"
	"net/netip"
	"slices"
)

// Iface is a network interface with its addresses.
type Iface struct {
	// Ifi is the system interface.
	Ifi *net.Interface

	// Prefixes are the addresses configured on the interface, with their
	// masks.
	Prefixes []netip.Prefix
}

// Interfaces lists the system's interfaces. An interface whose addresses
// cannot be read is left out.
func Interfaces() ([]Iface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Iface, 0, len(all))
	for i := range all {
		addrs, err := all[i].Addrs()
		if err != nil {
			continue
		}
		in := Iface{Ifi: &all[i]}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				in.Prefixes = append(in.Prefixes, p)
			}
		}
		out = append(out, in)
	}
	return out, nil
}

// Select returns the interfaces that are up, not loopback and have every flag
// in need ([net.FlagMulticast] or [net.FlagBroadcast]), restricted to names
// when names is not empty. The named interfaces are used whatever they are,
// virtual ones included. Without names, virtual interfaces (see [IsVirtual])
// are skipped unless virtual is true.
func Select(all []Iface, names []string, need net.Flags, virtual bool) []Iface {
	var out []Iface
	for _, in := range all {
		f := in.Ifi.Flags
		if f&net.FlagUp == 0 || f&need != need || f&net.FlagLoopback != 0 {
			continue
		}
		if len(names) > 0 {
			if !slices.Contains(names, in.Ifi.Name) {
				continue
			}
		} else if !virtual && IsVirtual(in.Ifi.Name, f) {
			continue
		}
		out = append(out, in)
	}
	return out
}

// Skipped returns the interfaces that Select drops only because they are
// virtual: the ones a call with virtual true would add to a call with
// virtual false. It is empty when names is not empty or virtual is true.
func Skipped(all []Iface, names []string, need net.Flags, virtual bool) []Iface {
	if len(names) > 0 || virtual {
		return nil
	}
	var out []Iface
	for _, in := range Select(all, nil, need, true) {
		if IsVirtual(in.Ifi.Name, in.Ifi.Flags) {
			out = append(out, in)
		}
	}
	return out
}

// FirstAddrs returns the first IPv4 address and the first link-local IPv6
// address of in, the latter with the interface as its zone. Either is the
// zero Addr when in has none.
func (in Iface) FirstAddrs() (v4, v6 netip.Addr) {
	for _, p := range in.Prefixes {
		a := p.Addr()
		switch {
		case a.Is4() && !v4.IsValid():
			v4 = a
		case a.Is6() && !v6.IsValid() && a.IsLinkLocalUnicast():
			v6 = a.WithZone(in.Ifi.Name)
		}
	}
	return v4, v6
}

// IfaceNamer returns a function that maps a source address to the name of
// the first interface in all whose subnet holds it, or "".
func IfaceNamer(all []Iface) func(netip.Addr) string {
	return func(a netip.Addr) string {
		for _, in := range all {
			for _, p := range in.Prefixes {
				if p.Contains(a.WithZone("")) {
					return in.Ifi.Name
				}
			}
		}
		return ""
	}
}
