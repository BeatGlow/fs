package ssdp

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
	up := net.FlagUp | net.FlagMulticast
	all := []ifaceInfo{
		fakeIface("en0", up),
		fakeIface("lo0", up|net.FlagLoopback),
		fakeIface("down0", net.FlagMulticast),
		fakeIface("nomc0", net.FlagUp),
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

func TestPickAddrs(t *testing.T) {
	t.Parallel()
	in := fakeIface("en0", net.FlagUp, "fd00::5/64", "fe80::1/64", "192.168.1.5/24", "10.0.0.5/8", "fe80::2/64")
	v4, v6 := in.pickAddrs()
	if v4 != netip.MustParseAddr("192.168.1.5") || v6 != netip.MustParseAddr("fe80::1%en0") {
		t.Errorf("pickAddrs = %v, %v", v4, v6)
	}
	v4, v6 = fakeIface("x", 0).pickAddrs()
	if v4.IsValid() || v6.IsValid() {
		t.Errorf("empty interface gave %v, %v", v4, v6)
	}
}

func TestIfaceNamer(t *testing.T) {
	t.Parallel()
	namer := ifaceNamer([]ifaceInfo{fakeIface("en0", 0, "192.168.1.5/24", "fe80::1/64"), fakeIface("en1", 0, "10.0.0.5/8")})
	for addr, want := range map[string]string{"192.168.1.77": "en0", "10.9.9.9": "en1", "fe80::abcd%en0": "en0", "172.16.0.1": ""} {
		if got := namer(netip.MustParseAddr(addr)); got != want {
			t.Errorf("namer(%s) = %q, want %q", addr, got, want)
		}
	}
}

// loopbackIface returns the system loopback interface dressed as a usable
// one, or skips the test.
func loopbackIface(t *testing.T) ifaceInfo {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for i := range all {
		if all[i].Flags&net.FlagLoopback != 0 {
			ifi := all[i]
			ifi.Flags = net.FlagUp | net.FlagMulticast
			return ifaceInfo{ifi: &ifi, addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
		}
	}
	t.Skip("no loopback interface")
	return ifaceInfo{}
}

func TestSystemEndpointsLoopback(t *testing.T) {
	lo := loopbackIface(t)
	old := listInterfaces
	listInterfaces = func() ([]ifaceInfo, error) { return []ifaceInfo{lo}, nil }
	t.Cleanup(func() { listInterfaces = old })

	b, err := New(Options{Notify: true, NoIPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	eps, err := b.systemEndpoints(context.Background())
	if err != nil {
		t.Skipf("multicast sockets unavailable here: %v", err)
	}
	defer func() {
		for _, ep := range eps {
			_ = ep.Conn.Close()
		}
	}()
	if len(eps) == 0 || len(eps[0].Dests) != 1 || eps[0].Dests[0] != netip.AddrPortFrom(group4, 1900) {
		t.Errorf("endpoints = %+v", eps)
	}
}

func TestSystemEndpointsNoUsableInterface(t *testing.T) {
	old := listInterfaces
	listInterfaces = func() ([]ifaceInfo, error) { return nil, nil }
	t.Cleanup(func() { listInterfaces = old })
	b, _ := New(Options{})
	eps, err := b.systemEndpoints(context.Background())
	if err != nil || len(eps) != 0 {
		t.Errorf("systemEndpoints = %v, %v", eps, err)
	}
	if err := b.Run(t.Context(), nil); err == nil {
		t.Error("Run with no interfaces returned nil")
	}
}
