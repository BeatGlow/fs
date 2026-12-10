package netbios

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func fakeIface(name string, flags net.Flags, prefixes ...string) ifaceInfo {
	in := ifaceInfo{ifi: &net.Interface{Index: 1, Name: name, Flags: flags}}
	for _, p := range prefixes {
		in.addrs = append(in.addrs, netip.MustParsePrefix(p))
	}
	return in
}

func TestUsable(t *testing.T) {
	t.Parallel()
	up := net.FlagUp | net.FlagBroadcast
	all := []ifaceInfo{
		fakeIface("en0", up),
		fakeIface("lo0", up|net.FlagLoopback),
		fakeIface("down0", net.FlagBroadcast),
		fakeIface("nobc0", net.FlagUp),
		fakeIface("en1", up),
	}
	names := func(in []ifaceInfo) []string {
		var out []string
		for _, i := range in {
			out = append(out, i.ifi.Name)
		}
		return out
	}
	if got := names(usable(all, nil)); !slices.Equal(got, []string{"en0", "en1"}) {
		t.Errorf("usable(all) = %v", got)
	}
	if got := names(usable(all, []string{"en1", "lo0"})); !slices.Equal(got, []string{"en1"}) {
		t.Errorf("usable(en1,lo0) = %v", got)
	}
}

func TestPickNet(t *testing.T) {
	t.Parallel()
	in := fakeIface("en0", net.FlagUp, "fe80::1/64", "10.0.0.1/32", "192.168.1.5/24", "10.0.0.5/8")
	if p, ok := in.pickNet(); !ok || p != netip.MustParsePrefix("192.168.1.5/24") {
		t.Errorf("pickNet = %v, %v", p, ok)
	}
	if _, ok := fakeIface("x", 0, "fe80::1/64").pickNet(); ok {
		t.Error("pickNet found an IPv4 network on an IPv6-only interface")
	}
}

func TestSystemEndpointsLoopback(t *testing.T) {
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	var lo ifaceInfo
	for i := range all {
		if all[i].Flags&net.FlagLoopback != 0 {
			ifi := all[i]
			ifi.Flags = net.FlagUp | net.FlagBroadcast
			lo = ifaceInfo{ifi: &ifi, addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
		}
	}
	if lo.ifi == nil {
		t.Skip("no loopback interface")
	}
	old := listInterfaces
	listInterfaces = func() ([]ifaceInfo, error) { return []ifaceInfo{lo}, nil }
	t.Cleanup(func() { listInterfaces = old })

	b, _ := New(Options{})
	eps, err := b.systemEndpoints(context.Background())
	if err != nil || len(eps) != 1 {
		t.Fatalf("systemEndpoints = %v, %v", eps, err)
	}
	defer eps[0].Conn.Close() //nolint:errcheck // test cleanup
	if eps[0].Dests[0] != netip.MustParseAddrPort("127.255.255.255:137") || eps[0].Subnet != netip.MustParsePrefix("127.0.0.0/8") {
		t.Errorf("endpoint = %+v", eps[0])
	}
}

func TestSystemEndpointsNoUsableInterface(t *testing.T) {
	old := listInterfaces
	listInterfaces = func() ([]ifaceInfo, error) { return nil, nil }
	t.Cleanup(func() { listInterfaces = old })
	b, _ := New(Options{})
	if err := b.Run(t.Context(), nil); err == nil {
		t.Error("Run with no interfaces returned nil")
	}
}
