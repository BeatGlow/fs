package mdns

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// sysNetwork is the operating system's network.
type sysNetwork struct{}

// Interfaces lists the system interfaces with their prefixes.
func (sysNetwork) Interfaces() ([]Interface, error) {
	nis, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(nis))
	for _, ni := range nis {
		ifc := Interface{Name: ni.Name, Index: ni.Index, Flags: ni.Flags}
		addrs, err := ni.Addrs()
		if err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if p, ok := prefixOf(ipn); ok {
						ifc.Prefixes = append(ifc.Prefixes, p)
					}
				}
			}
		}
		out = append(out, ifc)
	}
	return out, nil
}

func prefixOf(n *net.IPNet) (netip.Prefix, bool) {
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	a = a.Unmap()
	if a.Is4() && ones > 32 { // a v4-mapped address with a 128-bit mask
		ones -= 96
	}
	p := netip.PrefixFrom(a, ones)
	return p, p.IsValid()
}

// Open returns a socket on ifc. See Network.Open.
func (sysNetwork) Open(ifc Interface, v6, listen bool) (Link, error) {
	if v6 {
		return openV6(ifc, listen)
	}
	return openV4(ifc, listen)
}

// localAddr picks the address to bind an ephemeral socket to, so that queries
// leave with a source address on the interface.
func localAddr(ifc Interface, v6 bool) (netip.Addr, bool) {
	for _, p := range ifc.Prefixes {
		a := p.Addr()
		if !v6 && a.Is4() {
			return a, true
		}
		if v6 && a.Is6() && a.IsLinkLocalUnicast() {
			return a.WithZone(ifc.Name), true
		}
	}
	return netip.Addr{}, false
}

func listenAddr(a netip.Addr, listen bool, v6 bool) string {
	port := "0"
	if listen {
		port = strconv.Itoa(mdnsPort)
		if v6 {
			return net.JoinHostPort("::", port)
		}
		return net.JoinHostPort("0.0.0.0", port)
	}
	return net.JoinHostPort(a.String(), port)
}

// closeOnce makes Close idempotent for the link types below.
type closeOnce struct {
	once sync.Once
	err  error
}

func (c *closeOnce) do(f func() error) error {
	c.once.Do(func() { c.err = f() })
	return c.err
}

type link4 struct {
	pc     *ipv4.PacketConn
	ifc    Interface
	listen bool
	co     closeOnce
}

func openV4(ifc Interface, listen bool) (Link, error) {
	a, ok := localAddr(ifc, false)
	if !ok {
		return nil, errors.New("mdns: no IPv4 address")
	}
	conn, err := listenUDP("udp4", listenAddr(a, listen, false), listen)
	if err != nil {
		return nil, err
	}
	pc := ipv4.NewPacketConn(conn)
	ni := &net.Interface{Index: ifc.Index, Name: ifc.Name}
	fail := func(err error) (Link, error) {
		_ = conn.Close()
		return nil, err
	}
	if err := pc.SetControlMessage(ipv4.FlagTTL|ipv4.FlagInterface, true); err != nil {
		return fail(err)
	}
	if err := pc.SetMulticastInterface(ni); err != nil {
		return fail(err)
	}
	if err := pc.SetMulticastTTL(255); err != nil {
		return fail(err)
	}
	if err := pc.SetMulticastLoopback(true); err != nil {
		return fail(err)
	}
	if listen {
		if err := pc.JoinGroup(ni, &net.UDPAddr{IP: group4.Addr().AsSlice()}); err != nil {
			return fail(fmt.Errorf("join group: %w", err))
		}
	}
	return &link4{pc: pc, ifc: ifc, listen: listen}, nil
}

func (l *link4) Recv(buf []byte) (Packet, error) {
	for {
		n, cm, src, err := l.pc.ReadFrom(buf)
		if err != nil {
			return Packet{}, err
		}
		if cm != nil && l.listen && cm.IfIndex != 0 && cm.IfIndex != l.ifc.Index {
			continue // multicast for another interface's socket
		}
		ttl := -1
		if cm != nil {
			ttl = cm.TTL
		}
		ap, ok := udpAddrPort(src)
		if !ok {
			continue
		}
		return Packet{Data: buf[:n], Src: ap, TTL: ttl, Truncated: n == len(buf)}, nil
	}
}

func (l *link4) Send(b []byte, dst netip.AddrPort) error {
	cm := &ipv4.ControlMessage{IfIndex: l.ifc.Index}
	_, err := l.pc.WriteTo(b, cm, net.UDPAddrFromAddrPort(dst))
	return err
}

func (l *link4) Listening() bool { return l.listen }

func (l *link4) Close() error { return l.co.do(l.pc.Close) }

type link6 struct {
	pc     *ipv6.PacketConn
	ifc    Interface
	listen bool
	co     closeOnce
}

func openV6(ifc Interface, listen bool) (Link, error) {
	a, ok := localAddr(ifc, true)
	if !ok {
		return nil, errors.New("mdns: no IPv6 link-local address")
	}
	conn, err := listenUDP("udp6", listenAddr(a, listen, true), listen)
	if err != nil {
		return nil, err
	}
	pc := ipv6.NewPacketConn(conn)
	ni := &net.Interface{Index: ifc.Index, Name: ifc.Name}
	fail := func(err error) (Link, error) {
		_ = conn.Close()
		return nil, err
	}
	if err := pc.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface, true); err != nil {
		return fail(err)
	}
	if err := pc.SetMulticastInterface(ni); err != nil {
		return fail(err)
	}
	if err := pc.SetMulticastHopLimit(255); err != nil {
		return fail(err)
	}
	if err := pc.SetMulticastLoopback(true); err != nil {
		return fail(err)
	}
	if listen {
		if err := pc.JoinGroup(ni, &net.UDPAddr{IP: group6.Addr().AsSlice()}); err != nil {
			return fail(fmt.Errorf("join group: %w", err))
		}
	}
	return &link6{pc: pc, ifc: ifc, listen: listen}, nil
}

func (l *link6) Recv(buf []byte) (Packet, error) {
	for {
		n, cm, src, err := l.pc.ReadFrom(buf)
		if err != nil {
			return Packet{}, err
		}
		if cm != nil && l.listen && cm.IfIndex != 0 && cm.IfIndex != l.ifc.Index {
			continue
		}
		ttl := -1
		if cm != nil {
			ttl = cm.HopLimit
		}
		ap, ok := udpAddrPort(src)
		if !ok {
			continue
		}
		return Packet{Data: buf[:n], Src: ap, TTL: ttl, Truncated: n == len(buf)}, nil
	}
}

func (l *link6) Send(b []byte, dst netip.AddrPort) error {
	cm := &ipv6.ControlMessage{IfIndex: l.ifc.Index}
	_, err := l.pc.WriteTo(b, cm, net.UDPAddrFromAddrPort(dst))
	return err
}

func (l *link6) Listening() bool { return l.listen }

func (l *link6) Close() error { return l.co.do(l.pc.Close) }

func udpAddrPort(a net.Addr) (netip.AddrPort, bool) {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
}
