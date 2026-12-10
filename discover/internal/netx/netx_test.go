package netx

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	l := NewLimiter(10, 4096)
	n := 0
	for range 100 {
		if l.Allow(a, now) {
			n++
		}
	}
	if n != 10 {
		t.Errorf("burst allowed %d, want 10", n)
	}
	if !l.Allow(a, now.Add(time.Second)) {
		t.Error("bucket did not refill")
	}
	if !l.Allow(b, now) {
		t.Error("another source was limited")
	}
	l.Allow(netip.MustParseAddr("fe80::1%en0"), now)
	l.Allow(netip.MustParseAddr("fe80::1%en1"), now)
	if got := l.Sources(); got != 3 {
		t.Errorf("%d sources tracked, want 3: the zone must not make a new source", got)
	}
}

func TestLimiterBounded(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	l := NewLimiter(1, 100)
	for i := range 1000 {
		l.Allow(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), now)
	}
	if got := l.Sources(); got != 100 {
		t.Errorf("%d sources tracked, cap 100", got)
	}
	// The least recently seen source was forgotten, so it gets a new bucket.
	first := netip.AddrFrom4([4]byte{10, 1, 0, 0})
	if !l.Allow(first, now) {
		t.Error("an evicted source was still limited")
	}
}

func TestLimiterOff(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	for _, rate := range []int{0, -1} {
		l := NewLimiter(rate, 1)
		for range 1000 {
			if !l.Allow(netip.MustParseAddr("10.0.0.1"), now) {
				t.Fatalf("rate %d dropped a packet", rate)
			}
		}
	}
}

func fakeIface(name string, flags net.Flags, prefixes ...string) Iface {
	in := Iface{Ifi: &net.Interface{Index: 1, Name: name, Flags: flags}}
	for _, p := range prefixes {
		in.Prefixes = append(in.Prefixes, netip.MustParsePrefix(p))
	}
	return in
}

func TestSelect(t *testing.T) {
	t.Parallel()
	mc, bc := net.FlagUp|net.FlagMulticast, net.FlagUp|net.FlagBroadcast
	all := []Iface{
		fakeIface("en0", mc|net.FlagBroadcast),
		fakeIface("lo0", mc|net.FlagLoopback),
		fakeIface("down0", net.FlagMulticast),
		fakeIface("nomc0", bc),
		fakeIface("en1", mc),
	}
	names := func(in []Iface) []string {
		var out []string
		for _, i := range in {
			out = append(out, i.Ifi.Name)
		}
		return out
	}
	tests := []struct {
		names []string
		need  net.Flags
		want  []string
	}{
		{nil, net.FlagMulticast, []string{"en0", "en1"}},
		{[]string{"en1", "lo0"}, net.FlagMulticast, []string{"en1"}},
		{nil, net.FlagBroadcast, []string{"en0", "nomc0"}},
		{nil, 0, []string{"en0", "nomc0", "en1"}},
	}
	for _, tt := range tests {
		if got := names(Select(all, tt.names, tt.need)); !slices.Equal(got, tt.want) {
			t.Errorf("Select(%v, %v) = %v, want %v", tt.names, tt.need, got, tt.want)
		}
	}
}

func TestFirstAddrs(t *testing.T) {
	t.Parallel()
	in := fakeIface("en0", net.FlagUp, "fd00::5/64", "fe80::1/64", "192.168.1.5/24", "10.0.0.5/8", "fe80::2/64")
	v4, v6 := in.FirstAddrs()
	if v4 != netip.MustParseAddr("192.168.1.5") || v6 != netip.MustParseAddr("fe80::1%en0") {
		t.Errorf("FirstAddrs = %v, %v", v4, v6)
	}
	v4, v6 = fakeIface("x", 0).FirstAddrs()
	if v4.IsValid() || v6.IsValid() {
		t.Errorf("empty interface gave %v, %v", v4, v6)
	}
}

func TestIfaceNamer(t *testing.T) {
	t.Parallel()
	namer := IfaceNamer([]Iface{fakeIface("en0", 0, "192.168.1.5/24", "fe80::1/64"), fakeIface("en1", 0, "10.0.0.5/8")})
	for addr, want := range map[string]string{"192.168.1.77": "en0", "10.9.9.9": "en1", "fe80::abcd%en0": "en0", "172.16.0.1": ""} {
		if got := namer(netip.MustParseAddr(addr)); got != want {
			t.Errorf("namer(%s) = %q, want %q", addr, got, want)
		}
	}
}

// loopback returns the system loopback interface dressed as a usable one,
// or skips the test.
func loopback(t *testing.T) Iface {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for i := range all {
		if all[i].Flags&net.FlagLoopback != 0 {
			ifi := all[i]
			ifi.Flags = net.FlagUp | net.FlagMulticast
			return Iface{Ifi: &ifi, Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
		}
	}
	t.Skip("no loopback interface")
	return Iface{}
}

func TestOpenSenderAndListenGroup(t *testing.T) {
	lo := loopback(t)
	c, err := OpenSender(lo.Ifi, netip.MustParseAddr("127.0.0.1"), 2)
	if err != nil {
		t.Skipf("multicast sockets unavailable here: %v", err)
	}
	_ = c.Close()
	l, err := ListenGroup(t.Context(), []Iface{lo}, netip.MustParseAddr("239.255.255.250"), 0)
	if err != nil {
		t.Skipf("cannot join a group on loopback here: %v", err)
	}
	_ = l.Close()
	// No interface with an IPv6 link-local address: nobody can join.
	if l, err := ListenGroup(t.Context(), []Iface{lo}, netip.MustParseAddr("ff02::c"), 0); err == nil {
		_ = l.Close()
		t.Error("joined an IPv6 group without an IPv6 interface")
	}
}
