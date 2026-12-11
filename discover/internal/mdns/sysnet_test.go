package mdns

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// loopback returns the system's loopback interface with an IPv4 address.
func loopback(t *testing.T) Interface {
	t.Helper()
	ifs, err := sysNetwork{}.Interfaces()
	if err != nil {
		t.Skipf("listing interfaces: %v", err)
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagLoopback != 0 && ifc.Flags&net.FlagUp != 0 && hasFamily(ifc, false) {
			return ifc
		}
	}
	t.Skip("no loopback interface")
	return Interface{}
}

func TestSysInterfaces(t *testing.T) {
	t.Parallel()
	ifs, err := sysNetwork{}.Interfaces()
	if err != nil {
		t.Skipf("listing interfaces: %v", err)
	}
	for _, ifc := range ifs {
		if ifc.Name == "" || ifc.Index == 0 {
			t.Errorf("incomplete interface %+v", ifc)
		}
		for _, p := range ifc.Prefixes {
			if !p.IsValid() || p.Addr().Is4In6() {
				t.Errorf("%s: bad prefix %v", ifc.Name, p)
			}
		}
	}
}

func TestPrefixOf(t *testing.T) {
	t.Parallel()
	p, ok := prefixOf(&net.IPNet{IP: net.ParseIP("192.168.1.5"), Mask: net.CIDRMask(24, 32)})
	if !ok || p != netip.MustParsePrefix("192.168.1.5/24") {
		t.Errorf("v4 prefix = %v, %v", p, ok)
	}
	p, ok = prefixOf(&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)})
	if !ok || p != netip.MustParsePrefix("fe80::1/64") {
		t.Errorf("v6 prefix = %v, %v", p, ok)
	}
	if _, ok := prefixOf(&net.IPNet{IP: net.IP{1, 2, 3}, Mask: net.CIDRMask(8, 32)}); ok {
		t.Error("malformed IP accepted")
	}
}

func TestSysLinkUnicastRoundTrip(t *testing.T) {
	t.Parallel()
	ifc := loopback(t)
	a, err := sysNetwork{}.Open(ifc, false, false)
	if err != nil {
		t.Skipf("opening a socket: %v", err)
	}
	b, err := sysNetwork{}.Open(ifc, false, false)
	if err != nil {
		t.Skipf("opening a socket: %v", err)
	}
	if a.Listening() || b.Listening() {
		t.Error("ephemeral link reports listening")
	}
	dst := b.(*link4).pc.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := a.Send([]byte("ping"), dst); err != nil {
		t.Skipf("sending on loopback: %v", err)
	}
	errc := make(chan error, 1)
	var pkt Packet
	go func() {
		var err error
		pkt, err = b.Recv(make([]byte, 64))
		errc <- err
	}()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no datagram received")
	}
	if string(pkt.Data) != "ping" || !pkt.Src.Addr().IsLoopback() || pkt.TTL <= 0 || pkt.Truncated {
		t.Errorf("packet = %+v", pkt)
	}
	if err := a.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	// Closing unblocks Recv.
	go func() {
		_, err := b.Recv(make([]byte, 8))
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = b.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Error("Recv after Close succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock Recv")
	}
}

func TestSysOpenListenAndErrors(t *testing.T) {
	t.Parallel()
	ifc := loopback(t)
	l, err := sysNetwork{}.Open(ifc, false, true)
	if err != nil {
		t.Skipf("binding 5353 with reuse: %v", err)
	}
	if !l.Listening() {
		t.Error("listening link reports not listening")
	}
	_ = l.Close()
	if _, err := (sysNetwork{}).Open(Interface{Name: "x"}, false, false); err == nil {
		t.Error("opened a link on an interface without IPv4")
	}
	if _, err := (sysNetwork{}).Open(Interface{Name: "x"}, true, false); err == nil {
		t.Error("opened a link on an interface without IPv6")
	}
}

func TestSysIPv6Open(t *testing.T) {
	t.Parallel()
	ifs, err := sysNetwork{}.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, ifc := range selectInterfaces(ifs, nil, false) {
		if !hasFamily(ifc, true) {
			continue
		}
		l, err := sysNetwork{}.Open(ifc, true, false)
		if err != nil {
			t.Skipf("IPv6 socket on %s: %v", ifc.Name, err)
		}
		if l.Listening() {
			t.Error("ephemeral link reports listening")
		}
		_ = l.Close()
		_ = l.Close()
		return
	}
	t.Skip("no IPv6 capable interface")
}
