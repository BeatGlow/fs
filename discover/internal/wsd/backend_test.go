package wsd

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/beatglow/fs/discover/internal/registry"
)

const (
	devSrc   = "10.0.0.5:3702"
	devXAddr = "http://10.0.0.5:5357/" + "11111111-2222-3333-4444-555555555555"
)

func setup(t *testing.T, o Options, pages map[string]string) (*fakeConn, *collector, *fakeHTTP, func() error) {
	t.Helper()
	conn := newFakeConn()
	rt := &fakeHTTP{pages: pages}
	o.Endpoints = func(context.Context) ([]Endpoint, error) {
		return []Endpoint{{Conn: conn, Iface: "en0", Dests: []netip.AddrPort{mustAP("239.255.255.250:3702"), mustAP("[ff02::c%en0]:3702")}}}, nil
	}
	o.Client = newClient(t, rt)
	if o.SearchInterval == 0 {
		o.SearchInterval = -1
	}
	b, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	col := &collector{}
	done := runBackend(ctx, b, col.emit)
	return conn, col, rt, func() error {
		cancel()
		return <-done
	}
}

func TestRunSendsProbes(t *testing.T) {
	for _, noLegacy := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			conn, _, _, stop := setup(t, Options{NoLegacy: noLegacy}, nil)
			time.Sleep(time.Second)
			w := conn.writes()
			want := 12 // 3 rounds x 2 destinations x 2 dialects
			if noLegacy {
				want = 6
			}
			if len(w) != want {
				t.Fatalf("noLegacy=%v: sent %d packets, want %d", noLegacy, len(w), want)
			}
			var legacy, v6 int
			ids := map[string]bool{}
			for _, p := range w {
				m := strings.Index(p.data, "<d:Types>wsdp:Device</d:Types>")
				if m < 0 {
					t.Fatalf("probe lacks types: %s", p.data)
				}
				if strings.Contains(p.data, nsDiscovery05+"/Probe") {
					legacy++
				}
				if p.dest.Addr().Is6() {
					v6++
				}
				_, rest, _ := strings.Cut(p.data, "urn:uuid:")
				id := rest[:36]
				if ids[id] {
					t.Errorf("message id %s reused", id)
				}
				ids[id] = true
			}
			if v6 != want/2 || (!noLegacy && legacy != want/2) || (noLegacy && legacy != 0) {
				t.Errorf("v6=%d legacy=%d of %d", v6, legacy, want)
			}
			if err := stop(); err != nil {
				t.Errorf("Run = %v", err)
			}
		})
	}
}

func TestRunPeriodicProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _, _, stop := setup(t, Options{SearchInterval: time.Minute, NoLegacy: true}, nil)
		time.Sleep(30 * time.Second)
		before := len(conn.writes())
		time.Sleep(time.Minute)
		if after := len(conn.writes()); after != before*2 {
			t.Errorf("writes %d then %d; want a second round", before, after)
		}
		_ = stop()
	})
}

func TestRunAnnouncesComputer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		conn, col, rt, stop := setup(t, Options{}, map[string]string{devXAddr: metadataXML("DESKTOP-1/Workgroup:HOME")})
		conn.push(probeMatches(dialect11, "urn:uuid:m1", devEPR, pubComputerTypes, devXAddr), devSrc)
		synctest.Wait()
		got := col.all()
		if len(got) != 1 {
			t.Fatalf("got %d announcements: %+v", len(got), got)
		}
		a := got[0]
		if a.Source != registry.WSD || a.Kind != "smb" || a.ID != devEPR || a.Name != "DESKTOP-1" || a.Host != "DESKTOP-1" ||
			a.Domain != "HOME" || a.Model != "Windows 11" || a.Iface != "en0" || a.Gone || a.Attrs["manufacturer"] != "Microsoft" ||
			len(a.Addrs) != 1 || a.Addrs[0].String() != "10.0.0.5:445" || !a.Expires.Equal(start.Add(defaultTTL)) {
			t.Errorf("announcement = %+v", a)
		}
		reqs := rt.requests()
		if len(reqs) != 1 || reqs[0] != devXAddr || rt.method[0] != "POST" {
			t.Fatalf("requests = %v %v", rt.method, reqs)
		}
		if b := rt.bodies[0]; !strings.Contains(b, actionGet) || !strings.Contains(b, "<a:To>"+devEPR+"</a:To>") {
			t.Errorf("get body = %s", b)
		}
		_ = stop()
	})
}

func TestRunLegacyDialectGet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{}, map[string]string{devXAddr: metadataXML("OLD/Domain:corp.example.com")})
		conn.push(probeMatches(dialect05, "urn:uuid:m1", devEPR, pubComputerTypes, devXAddr), devSrc)
		synctest.Wait()
		if got := col.all(); len(got) != 1 || got[0].Domain != "corp.example.com" {
			t.Fatalf("announcements = %+v", got)
		}
		if b := rt.bodies[0]; !strings.Contains(b, nsAddr04) || !strings.Contains(b, dialect05.anonymous) {
			t.Errorf("legacy get used the wrong addressing: %s", b)
		}
		_ = stop()
	})
}

func TestRunIgnoresOtherDevices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{}, nil)
		conn.push(probeMatches(dialect11, "urn:uuid:p", "urn:uuid:printer", "wsdp:PrintDeviceType", "http://10.0.0.5/"), devSrc)
		synctest.Wait()
		if len(col.all()) != 0 || len(rt.requests()) != 0 {
			t.Errorf("announced %+v, requests %v", col.all(), rt.requests())
		}
		_ = stop()
	})
}

func TestRunDuplicateMessageIDHandledOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{}, map[string]string{devXAddr: metadataXML("PC/Workgroup:WG")})
		pkt := probeMatches(dialect11, "urn:uuid:same", devEPR, pubComputerTypes, devXAddr)
		for range 3 {
			conn.push(pkt, devSrc)
		}
		synctest.Wait()
		if n := len(col.all()); n != 1 {
			t.Errorf("%d announcements for one message id, want 1", n)
		}
		// A new message ID is a refresh: re-announced from the cache, no new fetch.
		conn.push(probeMatches(dialect11, "urn:uuid:other", devEPR, pubComputerTypes, devXAddr), devSrc)
		synctest.Wait()
		if n, f := len(col.all()), len(rt.requests()); n != 2 || f != 1 {
			t.Errorf("%d announcements, %d fetches; want 2 and 1", n, f)
		}
		_ = stop()
	})
}

func TestRunForeignXAddrIsNotFetched(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{}, map[string]string{"http://10.9.9.9:5357/x": metadataXML("EVIL/Workgroup:X")})
		for i, xa := range []string{"http://10.9.9.9:5357/x", "http://127.0.0.1:5357/x", "http://pc.local:5357/x", "file:///etc/passwd", ""} {
			conn.push(probeMatches(dialect11, "urn:uuid:"+string(rune('a'+i)), "urn:uuid:e"+string(rune('a'+i)), pubComputerTypes, xa), devSrc)
		}
		synctest.Wait()
		if len(rt.requests()) != 0 {
			t.Errorf("fetched %v", rt.requests())
		}
		// Still reported, with the address as name and no host or domain.
		got := col.all()
		if len(got) != 5 {
			t.Fatalf("%d announcements, want 5", len(got))
		}
		for _, a := range got {
			if a.Host != "" || a.Domain != "" || a.Name != "10.0.0.5" || a.Addrs[0].String() != "10.0.0.5:445" {
				t.Errorf("announcement = %+v", a)
			}
		}
		_ = stop()
	})
}

func TestRunMetadataFailureRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{FailTTL: time.Minute}, nil) // no page: 404
		probe := func(id string) {
			conn.push(probeMatches(dialect11, id, devEPR, pubComputerTypes, devXAddr), devSrc)
			synctest.Wait()
		}
		probe("urn:uuid:1")
		if got := col.all(); len(got) != 1 || got[0].Host != "" || got[0].Name != "10.0.0.5" {
			t.Fatalf("announcements = %+v", got)
		}
		probe("urn:uuid:2") // within FailTTL: refresh only
		if n := len(rt.requests()); n != 1 {
			t.Errorf("%d fetches within FailTTL, want 1", n)
		}
		time.Sleep(2 * time.Minute)
		rt.mu.Lock()
		rt.pages = map[string]string{devXAddr: metadataXML("PC/Workgroup:WG")}
		rt.mu.Unlock()
		probe("urn:uuid:3") // retry; the fetch completes during Wait
		got := col.all()
		if n := len(rt.requests()); n != 2 {
			t.Errorf("%d fetches after FailTTL, want 2", n)
		}
		if last := got[len(got)-1]; last.Host != "PC" || last.Domain != "WG" {
			t.Errorf("last announcement = %+v", last)
		}
		probe("urn:uuid:4") // metadata known: no more fetches
		if n := len(rt.requests()); n != 2 {
			t.Errorf("%d fetches, want 2", n)
		}
		_ = stop()
	})
}

func TestRunHelloAndBye(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, _, stop := setup(t, Options{}, map[string]string{devXAddr: metadataXML("PC/Workgroup:WG")})
		conn.push(hello(dialect11, "urn:uuid:h", devEPR, pubComputerTypes, devXAddr), devSrc)
		synctest.Wait()
		conn.push(bye(dialect11, "urn:uuid:b1", devEPR), "10.0.0.99:3702") // another host
		synctest.Wait()
		if n := len(col.all()); n != 1 {
			t.Fatalf("foreign Bye removed the service: %d announcements", n)
		}
		conn.push(bye(dialect11, "urn:uuid:b2", devEPR), devSrc)
		synctest.Wait()
		got := col.all()
		if len(got) != 2 || !got[1].Gone || got[1].ID != devEPR || got[1].Source != registry.WSD || got[1].Kind != "smb" {
			t.Fatalf("announcements = %+v", got)
		}
		conn.push(bye(dialect11, "urn:uuid:b3", devEPR), devSrc) // already gone
		conn.push(bye(dialect11, "urn:uuid:b4", "urn:uuid:unknown"), devSrc)
		synctest.Wait()
		if n := len(col.all()); n != 2 {
			t.Errorf("%d announcements, want 2", n)
		}
		_ = stop()
	})
}

func TestRunTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, _, stop := setup(t, Options{TTL: time.Minute}, map[string]string{devXAddr: metadataXML("PC/Workgroup:WG")})
		conn.push(probeMatches(dialect11, "urn:uuid:1", devEPR, pubComputerTypes, devXAddr), devSrc)
		synctest.Wait()
		time.Sleep(30 * time.Second)
		conn.push(probeMatches(dialect11, "urn:uuid:2", devEPR, pubComputerTypes, devXAddr), devSrc) // refresh to t=90s
		synctest.Wait()
		time.Sleep(45 * time.Second) // t=75s
		if n := len(col.all()); n != 2 {
			t.Fatalf("%d announcements at 75s, want 2", n)
		}
		time.Sleep(30 * time.Second) // t=105s
		got := col.all()
		if len(got) != 3 || !got[2].Gone || got[2].ID != devEPR {
			t.Fatalf("announcements = %+v", got)
		}
		_ = stop()
	})
}

func TestRunNegativeTTLNeverExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, _, stop := setup(t, Options{TTL: -1}, map[string]string{devXAddr: metadataXML("PC/Workgroup:WG")})
		conn.push(probeMatches(dialect11, "urn:uuid:1", devEPR, pubComputerTypes, devXAddr), devSrc)
		synctest.Wait()
		time.Sleep(48 * time.Hour)
		got := col.all()
		if len(got) != 1 || !got[0].Expires.IsZero() {
			t.Errorf("announcements = %+v", got)
		}
		_ = stop()
	})
}

func TestRunHostileInput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{MaxPacket: 2048}, map[string]string{devXAddr: metadataXML("PC/Workgroup:WG")})
		ok := probeMatches(dialect11, "urn:uuid:1", devEPR, pubComputerTypes, devXAddr)
		conn.push(ok+strings.Repeat(" ", 4096), devSrc)                                          // over MaxPacket
		conn.push("garbage", devSrc)                                                             // not XML
		conn.push(ok, "239.255.255.250:3702")                                                    // multicast source
		conn.push(ok, "0.0.0.0:3702")                                                            // unspecified source
		conn.push(ok, "10.0.0.5:0")                                                              // port zero
		conn.push(probeMatches(dialect11, "urn:uuid:2", "", pubComputerTypes, devXAddr), devSrc) // no EPR
		synctest.Wait()
		if len(col.all()) != 0 || len(rt.requests()) != 0 {
			t.Errorf("announcements %+v, requests %v", col.all(), rt.requests())
		}
		_ = stop()
	})
}

func TestRunMaxHosts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, _, stop := setup(t, Options{MaxHosts: 1}, nil)
		conn.push(probeMatches(dialect11, "urn:uuid:1", "urn:uuid:a", pubComputerTypes, ""), devSrc)
		synctest.Wait()
		conn.push(probeMatches(dialect11, "urn:uuid:2", "urn:uuid:b", pubComputerTypes, ""), "10.0.0.6:3702")
		synctest.Wait()
		if got := col.all(); len(got) != 1 || got[0].ID != "urn:uuid:a" {
			t.Errorf("announcements = %+v", got)
		}
		_ = stop()
	})
}

func TestRunRateLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, _, stop := setup(t, Options{PacketsPerSecond: 3}, nil)
		for i := range 20 {
			id := string(rune('a' + i))
			conn.push(probeMatches(dialect11, "urn:uuid:"+id, "urn:uuid:"+id, pubComputerTypes, ""), devSrc)
		}
		synctest.Wait()
		if n := len(col.all()); n != 3 {
			t.Errorf("%d announcements from one flooding source, want 3", n)
		}
		_ = stop()
	})
}

func TestRunListenerUsesIfaceOf(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := newFakeConn()
		b, err := New(Options{
			Client:         newClient(t, &fakeHTTP{}),
			SearchInterval: -1,
			Endpoints: func(context.Context) ([]Endpoint, error) {
				return []Endpoint{{Conn: conn, IfaceOf: func(netipAddr) string { return "br0" }}}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		col := &collector{}
		done := runBackend(ctx, b, col.emit)
		conn.push(hello(dialect11, "urn:uuid:h", devEPR, pubComputerTypes, ""), devSrc)
		synctest.Wait()
		if got := col.all(); len(got) != 1 || got[0].Iface != "br0" {
			t.Errorf("announcements = %+v", got)
		}
		if len(conn.writes()) != 0 {
			t.Error("listener-only endpoint sent packets")
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
}

func TestRunEndpointErrors(t *testing.T) {
	boom := errors.New("boom")
	b, _ := New(Options{Endpoints: func(context.Context) ([]Endpoint, error) { return nil, boom }})
	if err := b.Run(t.Context(), func(registry.Announcement) {}); !errors.Is(err, boom) {
		t.Errorf("Run = %v, want boom", err)
	}
	b, _ = New(Options{Endpoints: func(context.Context) ([]Endpoint, error) { return nil, nil }})
	if err := b.Run(t.Context(), func(registry.Announcement) {}); !errors.Is(err, errNoEndpoints) {
		t.Errorf("Run = %v, want errNoEndpoints", err)
	}
	if b.Source() != registry.WSD {
		t.Errorf("Source = %q", b.Source())
	}
}

type errConn struct {
	*fakeConn
	fails int
}

func (e *errConn) ReadFromUDPAddrPort(b []byte) (int, netipAP, error) {
	if e.fails > 0 {
		e.fails--
		return 0, netipAP{}, errors.New("transient")
	}
	return e.fakeConn.ReadFromUDPAddrPort(b)
}

func TestRunSurvivesReadErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fc := newFakeConn()
		b, _ := New(Options{
			Client:         newClient(t, &fakeHTTP{}),
			SearchInterval: -1,
			Endpoints: func(context.Context) ([]Endpoint, error) {
				return []Endpoint{{Conn: &errConn{fakeConn: fc, fails: 3}}}, nil
			},
		})
		ctx, cancel := context.WithCancel(t.Context())
		col := &collector{}
		done := runBackend(ctx, b, col.emit)
		fc.push(hello(dialect11, "urn:uuid:h", devEPR, pubComputerTypes, ""), devSrc)
		time.Sleep(10 * time.Second)
		if n := len(col.all()); n != 1 {
			t.Errorf("%d announcements after transient read errors, want 1", n)
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
}

// noXAddrs is a ProbeMatch without XAddrs, as Samba wsdd sends it.
func noXAddrs(id string) string {
	return soap(dialect11, id, `<wsd:ProbeMatches><wsd:ProbeMatch><wsa:EndpointReference><wsa:Address>`+devEPR+
		`</wsa:Address></wsa:EndpointReference><wsd:Types>`+pubComputerTypes+`</wsd:Types></wsd:ProbeMatch></wsd:ProbeMatches>`)
}

func resolveMatches(id, epr, xaddrs string) string {
	return soap(dialect11, id, `<wsd:ResolveMatches><wsd:ResolveMatch>`+target(epr, pubComputerTypes, xaddrs)+`</wsd:ResolveMatch></wsd:ResolveMatches>`)
}

func resolvesSent(conn *fakeConn) []sentPkt {
	var out []sentPkt
	for _, w := range conn.writes() {
		if strings.Contains(w.data, "/Resolve<") {
			out = append(out, w)
		}
	}
	return out
}

func TestRunResolvesMatchWithoutXAddrs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{}, map[string]string{devXAddr: metadataXML("FAKESMB/Workgroup:HOME")})
		conn.push(noXAddrs("urn:uuid:m1"), devSrc)
		synctest.Wait()
		if got := col.all(); len(got) != 1 || got[0].Name != "10.0.0.5" {
			t.Fatalf("before the resolve: %+v", got)
		}
		rs := resolvesSent(conn)
		// One resolve per destination of the search socket (IPv4 and IPv6 group).
		if len(rs) != 2 || rs[0].dest != mustAP("239.255.255.250:3702") || !strings.Contains(rs[0].data, "<a:Address>"+devEPR+"</a:Address>") {
			t.Fatalf("resolves = %+v", rs)
		}
		// A repeat of the probe match must not send a second resolve.
		conn.push(noXAddrs("urn:uuid:m2"), devSrc)
		synctest.Wait()
		if n := len(resolvesSent(conn)); n != 2 {
			t.Errorf("%d resolves after a repeat, want 2", n)
		}
		conn.push(resolveMatches("urn:uuid:r1", devEPR, devXAddr), devSrc)
		synctest.Wait()
		got := col.all()
		if len(got) == 0 {
			t.Fatal("no announcements")
		}
		if last := got[len(got)-1]; last.Name != "FAKESMB" || last.Domain != "HOME" {
			t.Fatalf("announcements = %+v", got)
		}
		if reqs := rt.requests(); len(reqs) != 1 || reqs[0] != devXAddr {
			t.Errorf("requests = %v", reqs)
		}
		_ = stop()
	})
}

func TestRunIgnoresUnsolicitedResolveMatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{}, map[string]string{devXAddr: metadataXML("X/Workgroup:HOME")})
		conn.push(resolveMatches("urn:uuid:r1", devEPR, devXAddr), devSrc)
		// A different host answering for an endpoint we asked another about.
		conn.push(noXAddrs("urn:uuid:m1"), devSrc)
		synctest.Wait()
		conn.push(resolveMatches("urn:uuid:r2", devEPR, "http://10.0.0.9:5357/x"), "10.0.0.9:3702")
		synctest.Wait()
		if len(rt.requests()) != 0 {
			t.Errorf("fetched %v", rt.requests())
		}
		for _, a := range col.all() {
			if a.Name != "10.0.0.5" {
				t.Errorf("announcement = %+v", a)
			}
		}
		_ = stop()
	})
}
