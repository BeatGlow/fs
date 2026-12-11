package netbios

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/discover/internal/netx"
	"github.com/BeatGlow/fs/internal/logx"
)

func fakeIface(name string, flags net.Flags, prefixes ...string) netx.Iface {
	in := netx.Iface{Ifi: &net.Interface{Index: 1, Name: name, Flags: flags}}
	for _, p := range prefixes {
		in.Prefixes = append(in.Prefixes, netip.MustParsePrefix(p))
	}
	return in
}

func TestPickNet(t *testing.T) {
	t.Parallel()
	in := fakeIface("en0", net.FlagUp, "fe80::1/64", "10.0.0.1/32", "192.168.1.5/24", "10.0.0.5/8")
	if p, ok := pickNet(in); !ok || p != netip.MustParsePrefix("192.168.1.5/24") {
		t.Errorf("pickNet = %v, %v", p, ok)
	}
	if _, ok := pickNet(fakeIface("x", 0, "fe80::1/64")); ok {
		t.Error("pickNet found an IPv4 network on an IPv6-only interface")
	}
}

func TestSystemEndpointsLoopback(t *testing.T) {
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	var lo netx.Iface
	for i := range all {
		if all[i].Flags&net.FlagLoopback != 0 {
			ifi := all[i]
			ifi.Flags = net.FlagUp | net.FlagBroadcast
			lo = netx.Iface{Ifi: &ifi, Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
		}
	}
	if lo.Ifi == nil {
		t.Skip("no loopback interface")
	}
	old := listInterfaces
	listInterfaces = func() ([]netx.Iface, error) { return []netx.Iface{lo}, nil }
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
	listInterfaces = func() ([]netx.Iface, error) { return nil, nil }
	t.Cleanup(func() { listInterfaces = old })
	b, _ := New(Options{})
	if err := b.Run(t.Context(), nil); err == nil {
		t.Error("Run with no interfaces returned nil")
	}
}

func TestSystemEndpointsSkipsVirtual(t *testing.T) {
	old := listInterfaces
	listInterfaces = func() ([]netx.Iface, error) {
		in := netx.Iface{
			Ifi:      &net.Interface{Index: 9, Name: "utun3", Flags: net.FlagUp | net.FlagBroadcast | net.FlagPointToPoint},
			Prefixes: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")},
		}
		return []netx.Iface{in}, nil
	}
	t.Cleanup(func() { listInterfaces = old })

	var buf bytes.Buffer
	lg := logx.New(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	b, err := New(Options{Log: lg})
	if err != nil {
		t.Fatal(err)
	}
	eps, err := b.systemEndpoints(context.Background())
	if err != nil || len(eps) != 0 {
		t.Errorf("systemEndpoints = %v, %v, want no endpoints", eps, err)
	}
	if got := buf.String(); !strings.Contains(got, "skipping virtual interface") || !strings.Contains(got, "interface=utun3") {
		t.Errorf("log = %q, want the skipped interface", got)
	}
}
