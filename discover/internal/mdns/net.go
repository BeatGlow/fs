package mdns

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/BeatGlow/fs/discover/internal/netx"
)

// ErrNoInterface is returned by Run when no usable network interface could be
// opened.
var ErrNoInterface = errors.New("mdns: no usable network interface")

const mdnsPort = 5353

var (
	group4 = netip.MustParseAddrPort("224.0.0.251:5353")
	group6 = netip.MustParseAddrPort("[ff02::fb]:5353")
)

// Interface describes a network interface and its addresses.
type Interface struct {
	// Name is the system name, for example "en0". It is also the zone of
	// link-local IPv6 addresses.
	Name string

	// Index is the system interface index.
	Index int

	// Flags are the interface flags.
	Flags net.Flags

	// Prefixes are the addresses configured on the interface, with their
	// masks. A source or record address is on-link if a prefix contains it.
	Prefixes []netip.Prefix
}

// Packet is one received datagram. Data aliases the buffer given to Recv.
type Packet struct {
	// Data is the datagram payload.
	Data []byte

	// Src is the sender.
	Src netip.AddrPort

	// TTL is the IPv4 TTL or IPv6 hop limit, or -1 when the platform did not
	// report it.
	TTL int

	// Truncated reports that the datagram was larger than the buffer.
	Truncated bool
}

// Link is a socket bound to one interface and one address family.
type Link interface {
	// Recv blocks until a datagram arrives or the link is closed. buf is
	// the receive buffer.
	Recv(buf []byte) (Packet, error)

	// Send writes b to dst out of this link's interface.
	Send(b []byte, dst netip.AddrPort) error

	// Listening reports whether the link is bound to port 5353 and has
	// joined the multicast group, so it sees announcements.
	Listening() bool

	// Close closes the socket and unblocks Recv.
	Close() error
}

// Network is the source of interfaces and sockets. The default is the
// operating system; tests inject a fake.
type Network interface {
	// Interfaces lists the system's interfaces.
	Interfaces() ([]Interface, error)

	// Open returns a link on ifc for IPv4 (v6 false) or IPv6. With listen it
	// binds port 5353 with address reuse and joins the group; otherwise it
	// uses an ephemeral port. An error means this interface and family
	// cannot be used in that mode.
	Open(ifc Interface, v6, listen bool) (Link, error)
}

// selectInterfaces returns the interfaces to use. With names, those named
// (loopback and virtual allowed, so tests and single-host setups work);
// without, every interface that is up, multicast-capable and not loopback,
// and not virtual (see [netx.IsVirtual]) unless virtual is true.
func selectInterfaces(all []Interface, names []string, virtual bool) []Interface {
	var out []Interface
	for _, ifc := range all {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		if len(names) > 0 {
			if !slices.Contains(names, ifc.Name) {
				continue
			}
		} else if ifc.Flags&net.FlagMulticast == 0 || ifc.Flags&net.FlagLoopback != 0 ||
			(!virtual && netx.IsVirtual(ifc.Name, ifc.Flags)) {
			continue
		}
		out = append(out, ifc)
	}
	return out
}

// hasFamily reports whether ifc has an address that can source queries of
// the family.
func hasFamily(ifc Interface, v6 bool) bool {
	for _, p := range ifc.Prefixes {
		a := p.Addr()
		if v6 && a.Is6() && !a.Is4In6() && a.IsLinkLocalUnicast() {
			return true
		}
		if !v6 && a.Is4() {
			return true
		}
	}
	return false
}

// onLink reports whether addr can be reached directly on ifc: inside one of
// its prefixes, or link-local IPv6.
func onLink(ifc Interface, addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if addr.Is6() && addr.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range ifc.Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// usableAddr rejects addresses a LAN host must not hand out as a server
// address: unspecified, loopback and multicast ones.
func usableAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast()
}

// asciiLower lower-cases ASCII letters only (RFC 6762 section 16).
func asciiLower(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return 'A' <= r && r <= 'Z' }) {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
