package ssdp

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

// loopbackIface returns the system loopback interface dressed as a usable
// one, or skips the test.
func loopbackIface(t *testing.T) netx.Iface {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for i := range all {
		if all[i].Flags&net.FlagLoopback != 0 {
			ifi := all[i]
			ifi.Flags = net.FlagUp | net.FlagMulticast
			return netx.Iface{Ifi: &ifi, Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
		}
	}
	t.Skip("no loopback interface")
	return netx.Iface{}
}

func TestSystemEndpointsLoopback(t *testing.T) {
	lo := loopbackIface(t)
	old := listInterfaces
	listInterfaces = func() ([]netx.Iface, error) { return []netx.Iface{lo}, nil }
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
	listInterfaces = func() ([]netx.Iface, error) { return nil, nil }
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

func TestSystemEndpointsSkipsVirtual(t *testing.T) {
	old := listInterfaces
	listInterfaces = func() ([]netx.Iface, error) {
		in := netx.Iface{
			Ifi:      &net.Interface{Index: 9, Name: "utun3", Flags: net.FlagUp | net.FlagMulticast | net.FlagPointToPoint},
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
