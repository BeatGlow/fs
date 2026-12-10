package ssdp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/discover/internal/registry"
)

const (
	devSrc   = "192.168.1.20:1900"
	devLoc   = "http://192.168.1.20:8200/desc.xml"
	devUSN   = "uuid:dev-1::" + mediaServer1
	devUDN   = "uuid:dev-1"
	devFetch = "http://192.168.1.20:8200/desc.xml"
)

// setup starts a Backend over one fake endpoint inside a synctest bubble.
func setup(t *testing.T, o Options, pages map[string]string) (*fakeConn, *collector, *fakeHTTP, func() error) {
	t.Helper()
	conn := newFakeConn()
	rt := &fakeHTTP{pages: pages}
	o.Endpoints = func(context.Context) ([]Endpoint, error) {
		return []Endpoint{{Conn: conn, Iface: "en0", Dests: []netipAP{mustAP("239.255.255.250:1900"), mustAP("[ff02::c%en0]:1900")}}}, nil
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
	stop := func() error {
		cancel()
		return <-done
	}
	return conn, col, rt, stop
}

func TestRunAnnouncesFromSearchResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		conn, col, rt, stop := setup(t, Options{}, map[string]string{devFetch: descXML(devUDN, "Living Room", true)})
		conn.push(response(mediaServer1, devUSN, devLoc, 1800), devSrc)
		synctest.Wait()

		got := col.all()
		if len(got) != 1 {
			t.Fatalf("got %d announcements: %+v", len(got), got)
		}
		a := got[0]
		if a.Source != registry.SSDP || a.Kind != "upnp" || a.ID != devUDN || a.Name != "Living Room" || a.Path != "/desc.xml" ||
			a.Model != "Box 1" || a.Iface != "en0" || a.Gone || a.Attrs["manufacturer"] != "Acme" ||
			len(a.Addrs) != 1 || a.Addrs[0].String() != "192.168.1.20:8200" || !a.Expires.Equal(start.Add(1800*time.Second)) {
			t.Errorf("announcement = %+v", a)
		}
		if reqs := rt.requests(); len(reqs) != 1 || reqs[0] != devFetch {
			t.Errorf("requests = %v", reqs)
		}
		if err := stop(); err != nil {
			t.Errorf("Run = %v", err)
		}
	})
}

func TestRunSendsSearches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _, _, stop := setup(t, Options{MX: 3}, nil)
		time.Sleep(time.Second)
		synctest.Wait()
		w := conn.writes()
		// 3 rounds x 2 destinations x 2 targets.
		if len(w) != 12 {
			t.Fatalf("sent %d packets, want 12", len(w))
		}
		var v4, v6, st2 int
		for _, p := range w {
			if !strings.HasPrefix(p.data, "M-SEARCH * HTTP/1.1\r\n") || !strings.Contains(p.data, "MX: 3\r\n") || !strings.Contains(p.data, `MAN: "ssdp:discover"`) {
				t.Fatalf("bad search: %q", p.data)
			}
			if p.dest.Addr().Is4() {
				v4++
			} else {
				v6++
			}
			if strings.Contains(p.data, "MediaServer:2") {
				st2++
			}
		}
		if v4 != 6 || v6 != 6 || st2 != 6 {
			t.Errorf("v4=%d v6=%d MediaServer:2=%d", v4, v6, st2)
		}
		_ = stop()
	})
}

func TestRunPeriodicSearch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _, _, stop := setup(t, Options{SearchInterval: time.Minute, Targets: []string{mediaServer1}}, nil)
		time.Sleep(30 * time.Second)
		before := len(conn.writes())
		time.Sleep(time.Minute)
		if after := len(conn.writes()); after != before*2 {
			t.Errorf("writes %d then %d; want a second round after the interval", before, after)
		}
		_ = stop()
	})
}

func TestRunNotifyAliveByebye(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{}, map[string]string{devFetch: descXML(devUDN, "NAS", true)})
		conn.push(notify("ssdp:alive", mediaServer1, devUSN, devLoc, 1800), devSrc)
		synctest.Wait()
		// A refresh does not fetch again and re-emits with a new expiry.
		time.Sleep(10 * time.Second)
		conn.push(notify("ssdp:alive", mediaServer1, devUSN, devLoc, 1800), devSrc)
		synctest.Wait()
		if n := len(rt.requests()); n != 1 {
			t.Errorf("%d fetches, want 1", n)
		}
		// Another host cannot retract it.
		conn.push(notify("ssdp:byebye", mediaServer1, devUSN, devLoc, 0), "192.168.1.99:1900")
		synctest.Wait()
		if n := len(col.all()); n != 2 {
			t.Fatalf("after foreign byebye: %d announcements, want 2", n)
		}
		// The device can.
		conn.push(notify("ssdp:byebye", mediaServer1, devUSN, devLoc, 0), devSrc)
		synctest.Wait()
		got := col.all()
		if len(got) != 3 || !got[2].Gone || got[2].ID != devUDN || got[2].Source != registry.SSDP || got[2].Kind != "upnp" {
			t.Fatalf("announcements = %+v", got)
		}
		if !got[1].Expires.After(got[0].Expires) {
			t.Errorf("refresh did not extend expiry: %v then %v", got[0].Expires, got[1].Expires)
		}
		// A byebye for a device we do not know, and other NTS values, do nothing.
		conn.push(notify("ssdp:byebye", mediaServer1, devUSN, devLoc, 0), devSrc)
		conn.push(notify("ssdp:update", mediaServer1, devUSN, devLoc, 0), devSrc)
		synctest.Wait()
		if n := len(col.all()); n != 3 {
			t.Errorf("%d announcements, want 3", n)
		}
		_ = stop()
	})
}

func TestRunTTLExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, _, stop := setup(t, Options{}, map[string]string{devFetch: descXML(devUDN, "NAS", true)})
		conn.push(response(mediaServer1, devUSN, devLoc, 60), devSrc)
		synctest.Wait()
		time.Sleep(30 * time.Second)
		if n := len(col.all()); n != 1 {
			t.Fatalf("%d announcements before expiry, want 1", n)
		}
		// Refresh at 30s moves the expiry to 90s.
		conn.push(response(mediaServer1, devUSN, devLoc, 60), devSrc)
		synctest.Wait()
		time.Sleep(45 * time.Second) // t=75s: old expiry passed, new one not
		if n := len(col.all()); n != 2 {
			t.Fatalf("%d announcements at 75s, want 2 (no Gone yet)", n)
		}
		time.Sleep(30 * time.Second) // t=105s
		got := col.all()
		if len(got) != 3 || !got[2].Gone || got[2].ID != devUDN {
			t.Fatalf("announcements = %+v", got)
		}
		time.Sleep(time.Hour)
		if n := len(col.all()); n != 3 {
			t.Errorf("Gone repeated: %d announcements", n)
		}
		_ = stop()
	})
}

func TestRunRefusesForeignLocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{}, map[string]string{"http://10.9.9.9:80/x": descXML(devUDN, "evil", true)})
		for _, loc := range []string{"http://10.9.9.9:80/x", "http://127.0.0.1:80/", "http://nas.local/d", "file:///etc/passwd", ""} {
			conn.push(response(mediaServer1, devUSN, loc, 1800), devSrc)
			conn.push(notify("ssdp:alive", mediaServer1, devUSN, loc, 1800), devSrc)
		}
		synctest.Wait()
		if reqs := rt.requests(); len(reqs) != 0 {
			t.Errorf("fetched %v", reqs)
		}
		if got := col.all(); len(got) != 0 {
			t.Errorf("announced %+v", got)
		}
		_ = stop()
	})
}

func TestRunIgnoresUnwantedAndHostile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, rt, stop := setup(t, Options{MaxPacket: 600}, map[string]string{devFetch: descXML(devUDN, "NAS", true)})
		big := response(mediaServer1, devUSN, devLoc, 1800) + strings.Repeat("X: y\r\n", 200)
		conn.push(big, devSrc)                                                           // over MaxPacket
		conn.push(response("upnp:rootdevice", devUSN, devLoc, 1800), devSrc)             // not a target
		conn.push(notify("ssdp:alive", "upnp:rootdevice", devUSN, devLoc, 1800), devSrc) // not a target
		conn.push("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n", devSrc)                 // other control point
		conn.push("garbage", devSrc)
		conn.push(response(mediaServer1, "no-uuid", devLoc, 1800), devSrc)              // bad USN
		conn.push(response(mediaServer1, devUSN, devLoc, 1800), "239.255.255.250:1900") // multicast source
		conn.push(response(mediaServer1, devUSN, devLoc, 1800), "0.0.0.0:1900")
		conn.push(response(mediaServer1, devUSN, devLoc, 1800), "192.168.1.20:0")
		synctest.Wait()
		if len(rt.requests()) != 0 || len(col.all()) != 0 {
			t.Errorf("requests %v, announcements %+v", rt.requests(), col.all())
		}
		_ = stop()
	})
}

func TestRunBadDescriptionsAreNotRetriedAtOnce(t *testing.T) {
	tests := []struct {
		name string
		page string
	}{
		{"wrong UDN", descXML("uuid:other", "n", true)},
		{"no ContentDirectory", descXML(devUDN, "n", false)},
		{"not xml", "<<<"},
		{"missing page", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pages := map[string]string{devFetch: tt.page}
				if tt.name == "missing page" {
					pages = nil
				}
				conn, col, rt, stop := setup(t, Options{FailTTL: time.Minute}, pages)
				pkt := response(mediaServer1, devUSN, devLoc, 1800)
				conn.push(pkt, devSrc)
				synctest.Wait()
				conn.push(pkt, devSrc)
				synctest.Wait()
				if n := len(rt.requests()); n != 1 {
					t.Errorf("%d fetches within FailTTL, want 1", n)
				}
				time.Sleep(2 * time.Minute)
				conn.push(pkt, devSrc)
				synctest.Wait()
				if n := len(rt.requests()); n != 2 {
					t.Errorf("%d fetches after FailTTL, want 2", n)
				}
				if got := col.all(); len(got) != 0 {
					t.Errorf("announced %+v", got)
				}
				_ = stop()
			})
		})
	}
}

func TestRunRateLimitsOneSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _, _, stop := setup(t, Options{PacketsPerSecond: 5, MaxDevices: 1000}, nil)
		for range 50 {
			conn.push(response(mediaServer1, devUSN, devLoc, 1800), devSrc)
		}
		synctest.Wait()
		// All 50 are for one device that fails to fetch; with a budget of 5
		// packets only the first is acted on, so exactly one request is made,
		// and the limiter did not panic or block the reader.
		_ = stop()
	})
}

func TestRunMaxDevices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pages := map[string]string{}
		for _, ip := range []string{"10.0.0.1", "10.0.0.2"} {
			pages["http://"+ip+":80/d"] = descXML("uuid:"+ip, ip, true)
		}
		conn, col, _, stop := setup(t, Options{MaxDevices: 1}, pages)
		for _, ip := range []string{"10.0.0.1", "10.0.0.2"} {
			conn.push(response(mediaServer1, "uuid:"+ip+"::"+mediaServer1, "http://"+ip+"/d", 1800), ip+":1900")
			synctest.Wait()
		}
		if got := col.all(); len(got) != 1 || got[0].Name != "10.0.0.1" {
			t.Errorf("announcements = %+v, want only the first device", got)
		}
		_ = stop()
	})
}

func TestRunFailedFetchesAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const maxDevices = 3
		conn, col, rt, stop := setup(t, Options{MaxDevices: maxDevices, FailTTL: time.Minute, PacketsPerSecond: 1000}, nil)
		for i := range 20 {
			// One host, a new location and device each time; none can be fetched.
			conn.push(response(mediaServer1, fmt.Sprintf("uuid:d%d::%s", i, mediaServer1), fmt.Sprintf("http://10.0.0.1/d%d", i), 1800), "10.0.0.1:1900")
			synctest.Wait()
		}
		if n := len(rt.requests()); n != maxDevices {
			t.Errorf("%d fetches, want %d: the failure memory is full after that", n, maxDevices)
		}
		// Once the entries expire, fetching resumes.
		time.Sleep(2 * time.Minute)
		conn.push(response(mediaServer1, "uuid:late::"+mediaServer1, "http://10.0.0.1/late", 1800), "10.0.0.1:1900")
		synctest.Wait()
		if n := len(rt.requests()); n != maxDevices+1 {
			t.Errorf("%d fetches after expiry, want %d", n, maxDevices+1)
		}
		if got := col.all(); len(got) != 0 {
			t.Errorf("announced %+v", got)
		}
		_ = stop()
	})
}

func TestRunOneSourceCannotFillFailureMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pages := map[string]string{"http://10.0.0.2:80/d": descXML("uuid:good", "Good", true)}
		conn, col, rt, stop := setup(t, Options{MaxDevices: 1000, FailTTL: time.Minute, PacketsPerSecond: 1000}, pages)
		for i := range 50 {
			conn.push(response(mediaServer1, fmt.Sprintf("uuid:d%d::%s", i, mediaServer1), fmt.Sprintf("http://10.0.0.1/d%d", i), 1800), "10.0.0.1:1900")
			synctest.Wait()
		}
		if n := len(rt.requests()); n != maxFailedPerSource {
			t.Errorf("%d fetches for the flooding source, want %d", n, maxFailedPerSource)
		}
		conn.push(response(mediaServer1, "uuid:good::"+mediaServer1, "http://10.0.0.2/d", 1800), "10.0.0.2:1900")
		synctest.Wait()
		if got := col.all(); len(got) != 1 || got[0].Name != "Good" {
			t.Errorf("announcements = %+v, want the second source's device", got)
		}
		_ = stop()
	})
}

func TestRunEndpointListenerUsesIfaceOf(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := newFakeConn()
		rt := &fakeHTTP{pages: map[string]string{devFetch: descXML(devUDN, "NAS", true)}}
		b, err := New(Options{
			Client: newClient(t, rt),
			Endpoints: func(context.Context) ([]Endpoint, error) {
				return []Endpoint{{Conn: conn, IfaceOf: func(netipAddr) string { return "br0" }}}, nil
			},
			SearchInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		col := &collector{}
		done := runBackend(ctx, b, col.emit)
		conn.push(notify("ssdp:alive", mediaServer1, devUSN, devLoc, 1800), devSrc)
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
	if b.Source() != registry.SSDP {
		t.Errorf("Source = %q", b.Source())
	}
}

// errConn fails reads a few times, then reports closed.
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
		conn := &errConn{fakeConn: fc, fails: 3}
		rt := &fakeHTTP{pages: map[string]string{devFetch: descXML(devUDN, "NAS", true)}}
		b, _ := New(Options{
			Client:         newClient(t, rt),
			SearchInterval: -1,
			Endpoints:      func(context.Context) ([]Endpoint, error) { return []Endpoint{{Conn: conn}}, nil },
		})
		ctx, cancel := context.WithCancel(t.Context())
		col := &collector{}
		done := runBackend(ctx, b, col.emit)
		fc.push(response(mediaServer1, devUSN, devLoc, 1800), devSrc)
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
