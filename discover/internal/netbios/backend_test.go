package netbios

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/discover/internal/registry"
)

const (
	bcastDest = "192.168.1.255:137"
	hostAddr  = "192.168.1.20"
	hostSrc   = hostAddr + ":137"
)

func setup(t *testing.T, o Options) (*fakeConn, *collector, func() error) {
	t.Helper()
	conn := newFakeConn()
	o.Endpoints = func(context.Context) ([]Endpoint, error) {
		return []Endpoint{{Conn: conn, Iface: "en0", Dests: []netip.AddrPort{mustAP(bcastDest)}, Subnet: netip.MustParsePrefix("192.168.1.0/24")}}, nil
	}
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
	return conn, col, func() error {
		cancel()
		return <-done
	}
}

// requestsTo returns the packets sent to dest.
func requestsTo(c *fakeConn, dest string) []string {
	var out []string
	for _, p := range c.writes() {
		if p.dest == mustAP(dest) {
			out = append(out, p.data)
		}
	}
	return out
}

// waitQuestions waits until the backend has sent at least n unicast
// questions to dest and returns them all. A round sends its unicast
// questions after its three broadcasts, which are spread by 100 to 200ms of
// random jitter each, and that delay adds up over the rounds; so a round's
// question can go out more than a second after the round's nominal start.
// Inside a synctest bubble the sleeps cost no real time.
func waitQuestions(t *testing.T, c *fakeConn, dest string, n int) []string {
	t.Helper()
	for range 100 {
		if u := requestsTo(c, dest); len(u) >= n {
			return u
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("fewer than %d unicast questions to %s after 5s", n, dest)
	return nil
}

// answerBroadcast makes the host answer the round's broadcast, and returns
// the unicast follow-up the backend then sends.
func answerBroadcast(t *testing.T, c *fakeConn, names ...nbName) string {
	t.Helper()
	b := requestsTo(c, bcastDest)
	if len(b) == 0 {
		t.Fatal("no broadcast sent")
	}
	c.push(string(statusResponse(idOf(b[0]), names...)), hostSrc)
	synctest.Wait()
	u := requestsTo(c, hostSrc)
	if len(u) == 0 {
		t.Fatal("no unicast follow-up sent")
	}
	return u[len(u)-1]
}

func TestRunBroadcastRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _, stop := setup(t, Options{})
		time.Sleep(time.Second)
		reqs := requestsTo(conn, bcastDest)
		if len(reqs) != 3 {
			t.Fatalf("%d broadcasts, want 3", len(reqs))
		}
		for _, r := range reqs {
			if r != reqs[0] || r[3] != 0x10 || r[5] != 1 || !strings.Contains(r, "CKAAAA") {
				t.Errorf("request = %q", r)
			}
		}
		if err := stop(); err != nil {
			t.Errorf("Run = %v", err)
		}
	})
}

func TestRunAnnouncesAfterUnicastConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		conn, col, stop := setup(t, Options{})
		time.Sleep(time.Second)
		follow := answerBroadcast(t, conn, windowsHost("DESKTOP-1", "HOME")...)
		if follow[3] != 0 || idOf(follow) == idOf(requestsTo(conn, bcastDest)[0]) {
			t.Errorf("follow-up is not a fresh unicast question: %q", follow[:4])
		}
		if len(col.all()) != 0 {
			t.Fatal("announced on a broadcast answer alone")
		}
		conn.push(string(statusResponse(idOf(follow), windowsHost("DESKTOP-1", "HOME")...)), hostSrc)
		synctest.Wait()
		got := col.all()
		if len(got) != 1 {
			t.Fatalf("announcements = %+v", got)
		}
		a := got[0]
		if a.Source != registry.NetBIOS || a.Kind != "smb" || a.ID != "DESKTOP-1@"+hostAddr || a.Name != "DESKTOP-1" || a.Host != "DESKTOP-1" ||
			a.Domain != "HOME" || a.Iface != "en0" || a.Gone || len(a.Addrs) != 1 || a.Addrs[0].String() != hostAddr+":445" ||
			!a.Expires.Equal(start.Add(time.Second+defaultTTL)) {
			t.Errorf("announcement = %+v", a)
		}
		// Repeated broadcast answers from a known host do not trigger more questions.
		n := len(requestsTo(conn, hostSrc))
		conn.push(string(statusResponse(idOf(requestsTo(conn, bcastDest)[0]), windowsHost("DESKTOP-1", "HOME")...)), hostSrc)
		synctest.Wait()
		if m := len(requestsTo(conn, hostSrc)); m != n {
			t.Errorf("%d unicast questions after %d", m, n)
		}
		_ = stop()
	})
}

func TestRunDoesNotAnnounceWithoutConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{})
		time.Sleep(time.Second)
		follow := answerBroadcast(t, conn, windowsHost("PC", "WG")...)
		good := string(statusResponse(idOf(follow), windowsHost("PC", "WG")...))
		conn.push(good, "192.168.1.99:137")                                                      // right ID, wrong host
		conn.push(string(statusResponse(idOf(follow)+1, windowsHost("PC", "WG")...)), hostSrc)   // wrong ID
		conn.push(string(statusResponse(idOf(follow), windowsHost("PC", "WG")[:2]...)), hostSrc) // no <20> name
		synctest.Wait()
		if got := col.all(); len(got) != 0 {
			t.Errorf("announced %+v", got)
		}
		_ = stop()
	})
}

func TestRunFollowUpAnsweredOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{})
		time.Sleep(time.Second)
		follow := answerBroadcast(t, conn, windowsHost("PC", "WG")...)
		good := string(statusResponse(idOf(follow), windowsHost("PC", "WG")...))
		conn.push(good, hostSrc)
		conn.push(good, hostSrc) // replayed
		synctest.Wait()
		if n := len(col.all()); n != 1 {
			t.Errorf("%d announcements, want 1", n)
		}
		_ = stop()
	})
}

func TestRunRefreshExpiryAndRename(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{SearchInterval: time.Minute, TTL: 90 * time.Second})
		time.Sleep(time.Second)
		follow := answerBroadcast(t, conn, windowsHost("PC", "WG")...)
		conn.push(string(statusResponse(idOf(follow), windowsHost("PC", "WG")...)), hostSrc)
		synctest.Wait()

		// Round 2 asks the known host by unicast; answer it to refresh.
		time.Sleep(time.Minute)
		u := waitQuestions(t, conn, hostSrc, 2)
		if len(u) != 2 {
			t.Fatalf("%d unicast questions after round 2, want 2", len(u))
		}
		conn.push(string(statusResponse(idOf(u[1]), windowsHost("PC", "WG")...)), hostSrc)
		synctest.Wait()
		if got := col.all(); len(got) != 2 || got[1].Gone || !got[1].Expires.After(got[0].Expires) {
			t.Fatalf("after refresh: %+v", got)
		}

		// Round 3: the host now reports another name.
		time.Sleep(time.Minute)
		u = waitQuestions(t, conn, hostSrc, 3)
		conn.push(string(statusResponse(idOf(u[2]), windowsHost("NEWNAME", "WG")...)), hostSrc)
		synctest.Wait()
		got := col.all()
		if len(got) != 4 || !got[2].Gone || got[2].ID != "PC@"+hostAddr || got[3].ID != "NEWNAME@"+hostAddr {
			t.Fatalf("after rename: %+v", got)
		}

		// Round 4 goes unanswered: expiry emits Gone.
		time.Sleep(3 * time.Minute)
		got = col.all()
		if last := got[len(got)-1]; !last.Gone || last.ID != "NEWNAME@"+hostAddr {
			t.Fatalf("after silence: %+v", got)
		}
		_ = stop()
	})
}

func TestRunHostsOption(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := netip.MustParseAddr("192.168.1.30")
		conn, col, stop := setup(t, Options{Hosts: []netip.Addr{host}})
		time.Sleep(time.Second)
		u := requestsTo(conn, "192.168.1.30:137")
		if len(u) != 1 || u[0][3] != 0 {
			t.Fatalf("unicast questions = %q", u)
		}
		conn.push(string(statusResponse(idOf(u[0]), windowsHost("SRV", "WG")...)), "192.168.1.30:137")
		synctest.Wait()
		if got := col.all(); len(got) != 1 || got[0].Name != "SRV" {
			t.Errorf("announcements = %+v", got)
		}
		_ = stop()
	})
}

func TestRunNeverExpiresWithNegativeTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{TTL: -1})
		time.Sleep(time.Second)
		follow := answerBroadcast(t, conn, windowsHost("PC", "WG")...)
		conn.push(string(statusResponse(idOf(follow), windowsHost("PC", "WG")...)), hostSrc)
		synctest.Wait()
		time.Sleep(48 * time.Hour)
		if got := col.all(); len(got) != 1 || !got[0].Expires.IsZero() {
			t.Errorf("announcements = %+v", got)
		}
		_ = stop()
	})
}

func TestRunUnsafeNamesStayOutOfHostAndDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{})
		time.Sleep(time.Second)
		names := []nbName{{"MY PC", 0x20, fActive}, {"WORK GROUP", 0x00, fActive | fGroup}}
		follow := answerBroadcast(t, conn, names...)
		conn.push(string(statusResponse(idOf(follow), names...)), hostSrc)
		synctest.Wait()
		got := col.all()
		if len(got) != 1 || got[0].Name != "MY PC" || got[0].Host != "" || got[0].Domain != "" {
			t.Errorf("announcements = %+v", got)
		}
		_ = stop()
	})
}

func TestRunDottedNameIsNoHost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{})
		time.Sleep(time.Second)
		names := []nbName{{"A.EXAMPLE.COM", 0x20, fActive}, {"WG", 0x00, fActive | fGroup}}
		follow := answerBroadcast(t, conn, names...)
		conn.push(string(statusResponse(idOf(follow), names...)), hostSrc)
		synctest.Wait()
		got := col.all()
		if len(got) != 1 || got[0].Host != "" {
			t.Errorf("announcements = %+v, want no host", got)
		}
		_ = stop()
	})
}

func TestRunHostileInput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{MaxPacket: 600})
		time.Sleep(time.Second)
		id := idOf(requestsTo(conn, bcastDest)[0])
		ok := string(statusResponse(id, windowsHost("PC", "WG")...))
		conn.push(ok+strings.Repeat("x", 1000), hostSrc)        // over MaxPacket
		conn.push("garbage", hostSrc)                           // not a response
		conn.push(string(nodeStatusRequest(id, true)), hostSrc) // a request
		conn.push(ok, "224.0.0.251:137")                        // multicast source
		conn.push(ok, "0.0.0.0:137")                            // unspecified source
		conn.push(ok, hostAddr+":0")                            // port zero
		conn.push(ok, "[fe80::1%en0]:137")                      // not IPv4
		synctest.Wait()
		if n := len(requestsTo(conn, hostSrc)); n != 0 {
			t.Errorf("%d follow-ups for hostile packets", n)
		}
		if len(col.all()) != 0 {
			t.Errorf("announced %+v", col.all())
		}
		_ = stop()
	})
}

func TestRunRateLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _, stop := setup(t, Options{PacketsPerSecond: 3})
		time.Sleep(time.Second)
		id := idOf(requestsTo(conn, bcastDest)[0])
		for range 50 {
			conn.push(string(statusResponse(id, windowsHost("PC", "WG")...)), hostSrc)
		}
		synctest.Wait()
		// One follow-up at most (the host is asked once while pending); the
		// flood is dropped without blocking the reader.
		if n := len(requestsTo(conn, hostSrc)); n != 1 {
			t.Errorf("%d follow-ups, want 1", n)
		}
		_ = stop()
	})
}

func TestRunMaxHosts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{MaxHosts: 1})
		time.Sleep(time.Second)
		id := idOf(requestsTo(conn, bcastDest)[0])
		for _, ip := range []string{"192.168.1.21", "192.168.1.22"} {
			conn.push(string(statusResponse(id, windowsHost("PC", "WG")...)), ip+":137")
			synctest.Wait()
			if u := requestsTo(conn, ip+":137"); len(u) == 1 {
				conn.push(string(statusResponse(idOf(u[0]), windowsHost("PC"+ip[len(ip)-1:], "WG")...)), ip+":137")
				synctest.Wait()
			}
		}
		if got := col.all(); len(got) != 1 {
			t.Errorf("announcements = %+v, want one", got)
		}
		_ = stop()
	})
}

func TestStaleIDsAreSwept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, col, stop := setup(t, Options{})
		time.Sleep(time.Second)
		follow := answerBroadcast(t, conn, windowsHost("PC", "WG")...)
		time.Sleep(time.Minute) // the follow-up ID is forgotten
		conn.push(string(statusResponse(idOf(follow), windowsHost("PC", "WG")...)), hostSrc)
		synctest.Wait()
		if len(col.all()) != 0 {
			t.Errorf("announced on a stale ID: %+v", col.all())
		}
		_ = stop()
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
	if b.Source() != registry.NetBIOS {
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
			SearchInterval: -1,
			Endpoints: func(context.Context) ([]Endpoint, error) {
				return []Endpoint{{Conn: &errConn{fakeConn: fc, fails: 3}, Dests: []netipAP{mustAP(bcastDest)}}}, nil
			},
		})
		ctx, cancel := context.WithCancel(t.Context())
		col := &collector{}
		done := runBackend(ctx, b, col.emit)
		time.Sleep(10 * time.Second)
		id := idOf(requestsTo(fc, bcastDest)[0])
		fc.push(string(statusResponse(id, windowsHost("PC", "WG")...)), hostSrc)
		synctest.Wait()
		if n := len(requestsTo(fc, hostSrc)); n != 1 {
			t.Errorf("%d follow-ups after transient read errors, want 1", n)
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
}
