package netx

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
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
		if got := names(Select(all, tt.names, tt.need, false)); !slices.Equal(got, tt.want) {
			t.Errorf("Select(%v, %v) = %v, want %v", tt.names, tt.need, got, tt.want)
		}
	}
}

func TestSelectVirtual(t *testing.T) {
	t.Parallel()
	mc := net.FlagUp | net.FlagMulticast
	all := []Iface{
		fakeIface("en0", mc),
		fakeIface("utun3", mc|net.FlagPointToPoint),
		fakeIface("docker0", mc),
		fakeIface("lo0", mc|net.FlagLoopback),
	}
	tests := []struct {
		name    string
		names   []string
		virtual bool
		want    []string
		skipped []string
	}{
		{"skipped by default", nil, false, []string{"en0"}, []string{"utun3", "docker0"}},
		{"included on request", nil, true, []string{"en0", "utun3", "docker0"}, nil},
		{"named virtual always used", []string{"docker0"}, false, []string{"docker0"}, nil},
		{"named physical only", []string{"en0"}, false, []string{"en0"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got, skipped []string
			for _, in := range Select(all, tt.names, net.FlagMulticast, tt.virtual) {
				got = append(got, in.Ifi.Name)
			}
			for _, in := range Skipped(all, tt.names, net.FlagMulticast, tt.virtual) {
				skipped = append(skipped, in.Ifi.Name)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Select = %v, want %v", got, tt.want)
			}
			if !slices.Equal(skipped, tt.skipped) {
				t.Errorf("Skipped = %v, want %v", skipped, tt.skipped)
			}
		})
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

func TestInterfaces(t *testing.T) {
	t.Parallel()
	all, err := Interfaces()
	if err != nil {
		t.Skipf("cannot list interfaces here: %v", err)
	}
	foundLoopback := false
	for _, in := range all {
		if in.Ifi == nil || in.Ifi.Name == "" {
			t.Fatalf("interface without a system interface: %+v", in)
		}
		for _, p := range in.Prefixes {
			if !p.IsValid() {
				t.Errorf("%s: invalid prefix %v", in.Ifi.Name, p)
			}
		}
		if in.Ifi.Flags&net.FlagLoopback == 0 {
			continue
		}
		for _, p := range in.Prefixes {
			if p.Addr().IsLoopback() {
				foundLoopback = true
			}
		}
	}
	if len(all) > 0 && !foundLoopback {
		t.Skip("no loopback interface with a loopback address")
	}
}

func TestOpenSenderSettings(t *testing.T) {
	t.Parallel()
	lo := loopback(t)
	c, err := OpenSender(lo.Ifi, netip.MustParseAddr("127.0.0.1"), 3)
	if err != nil {
		t.Skipf("multicast sockets unavailable here: %v", err)
	}
	defer func() { _ = c.Close() }()
	if got := c.LocalAddr().(*net.UDPAddr); !got.IP.Equal(net.IPv4(127, 0, 0, 1)) || got.Port == 0 {
		t.Errorf("bound to %v, want 127.0.0.1 and an ephemeral port", got)
	}
	pc := ipv4.NewPacketConn(c)
	if ttl, err := pc.MulticastTTL(); err != nil || ttl != 3 {
		t.Errorf("MulticastTTL = %d, %v, want 3", ttl, err)
	}
	if on, err := pc.MulticastLoopback(); err != nil || on {
		t.Errorf("MulticastLoopback = %v, %v, want off", on, err)
	}
}

func TestOpenSenderIPv6Settings(t *testing.T) {
	t.Parallel()
	lo := loopback(t)
	c, err := OpenSender(lo.Ifi, netip.IPv6Loopback(), 5)
	if err != nil {
		t.Skipf("IPv6 multicast sockets unavailable here: %v", err)
	}
	defer func() { _ = c.Close() }()
	pc := ipv6.NewPacketConn(c)
	if hops, err := pc.MulticastHopLimit(); err != nil || hops != 5 {
		t.Errorf("MulticastHopLimit = %d, %v, want 5", hops, err)
	}
	if on, err := pc.MulticastLoopback(); err != nil || on {
		t.Errorf("MulticastLoopback = %v, %v, want off", on, err)
	}
}

func TestOpenSenderBadLocal(t *testing.T) {
	t.Parallel()
	lo := loopback(t)
	// 192.0.2.0/24 is TEST-NET-1: no host has it, so the bind fails and
	// nothing is sent anywhere.
	c, err := OpenSender(lo.Ifi, netip.MustParseAddr("192.0.2.1"), 1)
	if err == nil {
		_ = c.Close()
		t.Skip("this host binds to addresses it does not own")
	}
	if c != nil {
		t.Error("OpenSender returned a connection with its error")
	}
}

func TestListenGroupNoJoin(t *testing.T) {
	t.Parallel()
	lo := loopback(t)
	tests := []struct {
		name  string
		ifs   []Iface
		group string
	}{
		{"no interfaces", nil, "239.255.255.250"},
		{"not a multicast group", []Iface{lo}, "127.0.0.1"},
		{"interface without the family", []Iface{fakeIface("en0", net.FlagUp, "192.168.1.5/24")}, "ff02::fb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := ListenGroup(t.Context(), tt.ifs, netip.MustParseAddr(tt.group), 0)
			if err == nil {
				_ = c.Close()
				t.Fatal("ListenGroup succeeded, want an error")
			}
			if c != nil {
				t.Error("ListenGroup returned a connection with its error")
			}
		})
	}
}

func TestListenGroupIPv6(t *testing.T) {
	t.Parallel()
	lo := loopback(t)
	lo.Prefixes = []netip.Prefix{netip.MustParsePrefix("fe80::1/64")}
	c, err := ListenGroup(t.Context(), []Iface{lo}, netip.MustParseAddr("ff02::c"), 0)
	if err != nil {
		t.Skipf("cannot join an IPv6 group on loopback here: %v", err)
	}
	defer func() { _ = c.Close() }()
	if a := c.LocalAddr().(*net.UDPAddr); a.Port == 0 {
		t.Errorf("not bound: %v", a)
	}
}

func TestListenShared(t *testing.T) {
	t.Parallel()
	a, err := ListenShared(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen here: %v", err)
	}
	defer func() { _ = a.Close() }()
	addr := a.LocalAddr().String()
	b, err := ListenShared(t.Context(), "udp4", addr)
	if err != nil {
		t.Fatalf("second bind of %s: %v", addr, err)
	}
	_ = b.Close()
	// A plain listener must not be able to take the port.
	if p, err := net.ListenPacket("udp4", addr); err == nil {
		_ = p.Close()
		t.Errorf("a non-sharing listener bound %s next to a shared one", addr)
	}
}

func TestListenSharedErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, network, addr string
	}{
		{"not a packet network", "tcp", "127.0.0.1:0"},
		{"bad address", "udp4", "127.0.0.1:99999"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := ListenShared(t.Context(), tt.network, tt.addr)
			if err == nil {
				_ = c.Close()
				t.Fatal("ListenShared succeeded, want an error")
			}
		})
	}
}
