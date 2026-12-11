package mdns

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/logx"
)

// run starts a backend on fn in the current synctest bubble and returns the
// collector and a stop function that cancels and waits for Run to return.
func run(t *testing.T, cfg Config) (*collector, func() error) {
	t.Helper()
	col := &collector{}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- New(cfg).Run(ctx, col.emit) }()
	return col, func() error {
		cancel()
		return <-errc
	}
}

func TestResolvesAdditionalSection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true})
		synctest.Wait()
		eph, lst := n.link("en0", false, false), n.link("en0", false, true)
		if eph == nil || lst == nil {
			t.Fatalf("links: ephemeral %v listening %v", eph, lst)
		}
		lst.deliver(nfsReply(t, 120), "192.168.1.20:5353")
		synctest.Wait()
		got, ok := col.last()
		if !ok {
			t.Fatal("no announcement")
		}
		want := registry.Announcement{
			Source: registry.MDNS, Kind: "nfs", ID: "music._nfs._tcp.local.", Name: "Music",
			Host: "nas.local", Path: "/export/music", Iface: "en0",
			Addrs:   []netip.AddrPort{netip.MustParseAddrPort("192.168.1.20:2049"), netip.MustParseAddrPort("[fe80::20%en0]:2049")},
			Attrs:   map[string]string{"path": "/export/music"},
			Expires: got.Expires,
		}
		if !announcementEqual(got, want) {
			t.Errorf("announcement\n got %+v\nwant %+v", got, want)
		}
		if d := time.Until(got.Expires); d != 120*time.Second {
			t.Errorf("expires in %v, want 120s", d)
		}
		if err := stop(); err != nil {
			t.Errorf("Run: %v", err)
		}
		if !eph.isClosed() || !lst.isClosed() {
			t.Error("links not closed")
		}
	})
}

func announcementEqual(a, b registry.Announcement) bool {
	if a.Source != b.Source || a.Kind != b.Kind || a.ID != b.ID || a.Name != b.Name || a.Host != b.Host ||
		a.Path != b.Path || a.User != b.User || a.Domain != b.Domain || a.Model != b.Model || a.Iface != b.Iface ||
		a.Gone != b.Gone || !a.Expires.Equal(b.Expires) || !slices.Equal(a.Addrs, b.Addrs) || len(a.Attrs) != len(b.Attrs) {
		return false
	}
	for k, v := range a.Attrs {
		if b.Attrs[k] != v {
			return false
		}
	}
	return true
}

func TestResolvesAcrossPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, MaxInterval: 10 * time.Second})
		synctest.Wait()
		l := n.link("en0", false, false)
		first := questionsOf(t, l.drain())
		if !slices.Contains(first, question{"_nfs._tcp.local.", dnsmessage.TypePTR}) {
			t.Fatalf("first query lacks the NFS PTR: %v", first)
		}
		const inst = "Music._nfs._tcp.local."
		l.deliver(response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)}, nil), "192.168.1.20:5353")
		synctest.Wait()
		qs := questionsOf(t, l.drain())
		for _, want := range []question{{"music._nfs._tcp.local.", dnsmessage.TypeSRV}, {"music._nfs._tcp.local.", dnsmessage.TypeTXT}} {
			if !slices.Contains(qs, want) {
				t.Errorf("follow-up lacks %v: %v", want, qs)
			}
		}
		l.deliver(response(t, []spec{srv(inst, "nas.local.", 2049, 120), txt(inst, 120, "path=/m")}, nil), "192.168.1.20:5353")
		synctest.Wait()
		qs = questionsOf(t, l.drain())
		if !slices.Contains(qs, question{"nas.local.", dnsmessage.TypeA}) {
			t.Errorf("no address query after SRV: %v", qs)
		}
		if _, ok := col.last(); ok {
			t.Fatal("announced before an address arrived")
		}
		l.deliver(response(t, []spec{a4("nas.local.", "192.168.1.20", 120)}, nil), "192.168.1.20:5353")
		synctest.Wait()
		got, ok := col.last()
		if !ok || got.Host != "nas.local" || got.Path != "/m" {
			t.Fatalf("announcement = %+v, %v", got, ok)
		}
		// Ephemeral-port replies carry 10 s TTLs at most; the backend holds them longer.
		if d := time.Until(got.Expires); d < 90*time.Second-time.Second {
			t.Errorf("expires in %v, want at least three re-query intervals", d)
		}
		_ = stop()
	})
}

func TestQueryBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		start := time.Now()
		_, stop := run(t, Config{Network: n, MaxInterval: 8 * time.Second, Kinds: []string{"nfs"}})
		synctest.Wait()
		time.Sleep(40 * time.Second)
		synctest.Wait()
		var offs []time.Duration
		for _, p := range n.link("en0", false, false).drain() {
			for _, q := range questionsOf(t, []sentPacket{p}) {
				if q.typ == dnsmessage.TypePTR && q.name == "_nfs._tcp.local." {
					offs = append(offs, p.at.Sub(start))
				}
			}
		}
		want := []time.Duration{0, 1 * time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second, 23 * time.Second, 31 * time.Second, 39 * time.Second}
		if !slices.Equal(offs, want) {
			t.Errorf("PTR query offsets = %v, want %v", offs, want)
		}
		_ = stop()
	})
}

func TestExpiryEmitsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true})
		synctest.Wait()
		n.link("en0", false, true).deliver(nfsReply(t, 120), "192.168.1.20:5353")
		synctest.Wait()
		time.Sleep(119 * time.Second)
		synctest.Wait()
		if last, _ := col.last(); last.Gone {
			t.Fatal("gone before TTL")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		last, _ := col.last()
		if !last.Gone || last.ID != "music._nfs._tcp.local." || last.Kind != "nfs" || last.Source != registry.MDNS {
			t.Errorf("last = %+v, want Gone for the NFS instance", last)
		}
		_ = stop()
	})
}

func TestGoodbye(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true})
		synctest.Wait()
		l := n.link("en0", false, true)
		l.deliver(nfsReply(t, 4500), "192.168.1.20:5353")
		synctest.Wait()
		count := len(col.all())
		l.deliver(response(t, []spec{ptr("_nfs._tcp.local.", "Music._nfs._tcp.local.", 0)}, nil), "192.168.1.20:5353")
		synctest.Wait()
		if len(col.all()) != count {
			t.Fatal("goodbye took effect before the one second grace")
		}
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		if last, _ := col.last(); !last.Gone {
			t.Errorf("last = %+v, want Gone after grace", last)
		}
		_ = stop()
	})
}

func TestRefreshQueriesAtEightyPercent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		_, stop := run(t, Config{Network: n, Continuous: true, Kinds: []string{"nfs"}})
		synctest.Wait()
		eph := n.link("en0", false, false)
		n.link("en0", false, true).deliver(nfsReply(t, 300), "192.168.1.20:5353")
		synctest.Wait()
		// The periodic schedule (1, 3, 7, ... 127, 255 s) is quiet between
		// 128 and 254 s; the refresh falls at 240 to 246 s.
		time.Sleep(200 * time.Second)
		synctest.Wait()
		eph.drain()
		time.Sleep(35 * time.Second)
		synctest.Wait()
		if qs := questionsOf(t, eph.drain()); slices.Contains(qs, question{"_nfs._tcp.local.", dnsmessage.TypePTR}) {
			t.Fatal("refreshed before 80 percent")
		}
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if qs := questionsOf(t, eph.drain()); !slices.Contains(qs, question{"_nfs._tcp.local.", dnsmessage.TypePTR}) {
			t.Fatalf("no refresh by 82 percent: %v", qs)
		}
		_ = stop()
	})
}

// TestQueryForm checks what a re-query looks like once an instance is
// known. From an ephemeral link every packet is a one-shot query with one
// question and no known answers, since responders cut legacy unicast replies
// at 512 bytes and avahi ignores one-shot queries that list known answers.
// A listening link, used when the ephemeral one cannot be opened, lists the
// instance as a known answer (RFC 6762 section 7.1).
func TestQueryForm(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		ephemeral bool // whether the ephemeral link opens
		known     bool // known answers wanted
	}{
		{name: "ephemeral link", ephemeral: true, known: false},
		{name: "listening link only", ephemeral: false, known: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := newFakeNet(en0)
				if !tt.ephemeral {
					n.failing[linkKey{"en0", false, false}] = errors.New("no socket")
				}
				_, stop := run(t, Config{Network: n, Kinds: []string{"nfs", "smb"}, Continuous: true, MaxInterval: 10 * time.Second})
				synctest.Wait()
				l := n.link("en0", false, !tt.ephemeral)
				l.drain()
				l.deliver(nfsReply(t, 4500), "192.168.1.20:5353")
				synctest.Wait()
				l.drain()
				time.Sleep(2 * time.Second) // the next scheduled query
				synctest.Wait()
				pkts := l.drain()
				if len(pkts) == 0 {
					t.Fatal("no query sent")
				}
				var known []string
				for _, p := range pkts {
					var parser dnsmessage.Parser
					if _, err := parser.Start(p.data); err != nil {
						t.Fatal(err)
					}
					qs, _ := parser.AllQuestions()
					if tt.ephemeral && len(qs) != 1 {
						t.Errorf("one-shot query with %d questions, want 1", len(qs))
					}
					answers, _ := parser.AllAnswers()
					for _, a := range answers {
						if p, ok := a.Body.(*dnsmessage.PTRResource); ok {
							known = append(known, p.PTR.String())
						}
					}
				}
				if got := slices.Contains(known, "Music._nfs._tcp.local."); got != tt.known {
					t.Errorf("known answers = %v, want the NFS instance listed: %v", known, tt.known)
				}
				_ = stop()
			})
		})
	}
}

func TestEnrichment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true})
		synctest.Wait()
		l := n.link("en0", false, true)
		const (
			smb  = "Capsule._smb._tcp.local."
			disk = "Capsule._adisk._tcp.local."
			dev  = "Capsule._device-info._tcp.local."
		)
		l.deliver(response(t,
			[]spec{ptr("_smb._tcp.local.", smb, 120)},
			[]spec{srv(smb, "capsule.local.", 445, 120), txt(smb, 120, "u=alice", "p=secret", "path=/private"), a4("capsule.local.", "192.168.1.30", 120)}), "192.168.1.30:5353")
		synctest.Wait()
		first, _ := col.last()
		if first.Model != "" || first.Attrs["adisk.dk0"] != "" {
			t.Fatalf("enriched too early: %+v", first)
		}
		l.deliver(response(t,
			[]spec{ptr("_adisk._tcp.local.", disk, 120), ptr("_device-info._tcp.local.", dev, 120)},
			[]spec{
				srv(disk, "capsule.local.", 9, 120), txt(disk, 120, "sys=waMa=0,adVF=0x100", "dk0=adVN=Data,adVF=0x82"),
				srv(dev, "capsule.local.", 0, 120), txt(dev, 120, "model=TimeCapsule8,119"),
			}), "192.168.1.30:5353")
		synctest.Wait()
		got, _ := col.last()
		if got.Kind != "smb" || got.Model != "TimeCapsule8,119" || got.Path != "" || got.User != "alice" || got.Attrs["adisk.dk0"] != "Data" {
			t.Errorf("enriched = %+v", got)
		}
		if got.Attrs["path"] != "/private" {
			t.Errorf("TXT path attribute = %q, want it kept", got.Attrs["path"])
		}
		if _, leaked := got.Attrs["p"]; leaked {
			t.Error("the TXT password key was kept")
		}
		for _, a := range col.all() {
			if a.Kind == "" {
				t.Errorf("enrichment instance announced on its own: %+v", a)
			}
		}
		_ = stop()
	})
}

func TestHostileInput(t *testing.T) {
	good := nfsReply(t, 120)
	loop := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, 0}
	txtOf := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, "k"+strings.Repeat("x", 10)+string(rune('a'+i%26))+strings.Repeat("y", 3)+string(rune('A'+i/26))+"="+strings.Repeat("v", 200))
		}
		return out
	}
	bigTXT, hugeTXT := txtOf(35), txtOf(200)
	const inst = "Music._nfs._tcp.local."
	tests := []struct {
		name string
		data []byte
		src  string
		ttl  int
		want bool // an announcement is expected
	}{
		{"good", good, "192.168.1.20:5353", 255, true},
		{"unknown ttl accepted", good, "192.168.1.20:5353", -1, true},
		{"wrong ttl", good, "192.168.1.20:5353", 64, false},
		{"wrong source port", good, "192.168.1.20:40000", 255, false},
		{"off-link source", good, "10.9.9.9:5353", 255, false},
		{"compression loop", loop, "192.168.1.20:5353", 255, false},
		{"garbage", []byte("not dns at all"), "192.168.1.20:5353", 255, false},
		{"empty", nil, "192.168.1.20:5353", 255, false},
		{"query not response", func() []byte {
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
			_ = b.StartQuestions()
			_ = b.Question(dnsmessage.Question{Name: mustName("_nfs._tcp.local."), Type: dnsmessage.TypePTR, Class: 1})
			m, _ := b.Finish()
			return m
		}(), "192.168.1.20:5353", 255, false},
		{"loopback address", response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
			[]spec{srv(inst, "nas.local.", 2049, 120), a4("nas.local.", "127.0.0.1", 120)}), "192.168.1.20:5353", 255, false},
		{"reflected private address", response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
			[]spec{srv(inst, "nas.local.", 2049, 120), txt(inst, 120), a4("nas.local.", "10.42.23.90", 120)}), "192.168.1.1:5353", 255, true},
		{"off-link public address", response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
			[]spec{srv(inst, "nas.local.", 2049, 120), a4("nas.local.", "8.8.8.8", 120)}), "192.168.1.20:5353", 255, false},
		{"multicast address", response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
			[]spec{srv(inst, "nas.local.", 2049, 120), a4("nas.local.", "224.0.0.1", 120)}), "192.168.1.20:5353", 255, false},
		{"address for unrelated host", response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
			[]spec{srv(inst, "nas.local.", 2049, 120), a4("other.local.", "192.168.1.9", 120)}), "192.168.1.20:5353", 255, false},
		{"srv port zero", response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
			[]spec{srv(inst, "nas.local.", 0, 120), a4("nas.local.", "192.168.1.20", 120)}), "192.168.1.20:5353", 255, false},
		{"ptr for unwanted type", response(t, []spec{ptr("_evil._tcp.local.", "x._evil._tcp.local.", 120)},
			[]spec{srv("x._evil._tcp.local.", "nas.local.", 80, 120), a4("nas.local.", "192.168.1.20", 120)}), "192.168.1.20:5353", 255, false},
		{"ptr target of the wrong type", response(t, []spec{ptr("_nfs._tcp.local.", "Music._smb._tcp.local.", 120)},
			[]spec{srv("Music._smb._tcp.local.", "nas.local.", 80, 120), a4("nas.local.", "192.168.1.20", 120)}), "192.168.1.20:5353", 255, false},
		{"huge txt", response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
			[]spec{srv(inst, "nas.local.", 2049, 120), txt(inst, 120, bigTXT...), a4("nas.local.", "192.168.1.20", 120)}), "192.168.1.20:5353", 255, true},
		{"txt beyond the packet limit", response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
			[]spec{srv(inst, "nas.local.", 2049, 120), txt(inst, 120, hugeTXT...), a4("nas.local.", "192.168.1.20", 120)}), "192.168.1.20:5353", 255, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newFakeNet(en0)
				col, stop := run(t, Config{Network: n, Continuous: true, Kinds: []string{"nfs"}})
				synctest.Wait()
				n.link("en0", false, true).deliverTTL(tt.data, tt.src, tt.ttl)
				synctest.Wait()
				got := len(col.all()) > 0
				if got != tt.want {
					t.Errorf("announced = %v, want %v (%+v)", got, tt.want, col.all())
				}
				if tt.name == "huge txt" {
					a, _ := col.last()
					if len(a.Attrs) > maxTXTEntries {
						t.Errorf("%d attrs kept, limit %d", len(a.Attrs), maxTXTEntries)
					}
					total := 0
					for k, v := range a.Attrs {
						total += len(k) + len(v)
					}
					if total > defaultMaxTXTBytes {
						t.Errorf("%d TXT bytes kept, limit %d", total, defaultMaxTXTBytes)
					}
				}
				_ = stop()
			})
		})
	}
}

func TestOversizePacketDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true, MaxPacket: 100})
		synctest.Wait()
		n.link("en0", false, true).deliver(nfsReply(t, 120), "192.168.1.20:5353")
		synctest.Wait()
		if len(col.all()) != 0 {
			t.Error("a packet over MaxPacket was processed")
		}
		_ = stop()
	})
}

func TestSourceRateLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true, SourceRate: 2, Kinds: []string{"nfs"}})
		synctest.Wait()
		l := n.link("en0", false, true)
		// Two packets from the flooder use the burst; the third is dropped.
		for range 3 {
			l.deliver([]byte("junk"), "192.168.1.66:5353")
		}
		l.deliver(nfsReply(t, 120), "192.168.1.66:5353")
		synctest.Wait()
		if len(col.all()) != 0 {
			t.Error("flooding source was not limited")
		}
		l.deliver(nfsReply(t, 120), "192.168.1.20:5353")
		synctest.Wait()
		if len(col.all()) == 0 {
			t.Error("a well-behaved source was limited")
		}
		_ = stop()
	})
}

func TestMaxInstances(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true, MaxInstances: 2, Kinds: []string{"nfs"}, SourceRate: -1})
		synctest.Wait()
		l := n.link("en0", false, true)
		for _, name := range []string{"a", "b", "c"} {
			inst := name + "._nfs._tcp.local."
			l.deliver(response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)},
				[]spec{srv(inst, name+".local.", 2049, 120), txt(inst, 120), a4(name+".local.", "192.168.1.5", 120)}), "192.168.1.5:5353")
		}
		synctest.Wait()
		ids := map[string]bool{}
		for _, a := range col.all() {
			ids[a.ID] = true
		}
		if len(ids) != 2 {
			t.Errorf("announced %v, want exactly 2 instances", ids)
		}
		_ = stop()
	})
}

func TestConflictingSRVAndCacheFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true, Kinds: []string{"nfs"}})
		synctest.Wait()
		l := n.link("en0", false, true)
		const inst = "Music._nfs._tcp.local."
		l.deliver(response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)}, []spec{
			{name: inst, typ: dnsmessage.TypeSRV, ttl: 120, host: "good.local.", port: 2049, prio: 0, wt: 10},
			txt(inst, 120),
			a4("good.local.", "192.168.1.20", 120),
			a4("evil.local.", "192.168.1.66", 120),
		}), "192.168.1.20:5353")
		l.deliver(response(t, nil, []spec{
			{name: inst, typ: dnsmessage.TypeSRV, ttl: 120, host: "evil.local.", port: 2049, prio: 5, wt: 10},
		}), "192.168.1.66:5353")
		synctest.Wait()
		if a, _ := col.last(); a.Host != "good.local" {
			t.Errorf("host = %q, a worse SRV displaced the better one", a.Host)
		}
		// With the cache-flush bit the owner's newest SRV wins.
		l.deliver(response(t, nil, []spec{
			{name: inst, typ: dnsmessage.TypeSRV, ttl: 120, flush: true, host: "new.local.", port: 2050},
			a4("new.local.", "192.168.1.21", 120),
		}), "192.168.1.21:5353")
		synctest.Wait()
		a, _ := col.last()
		if a.Host != "new.local" || a.Addrs[0] != netip.MustParseAddrPort("192.168.1.21:2050") {
			t.Errorf("after flush: %+v", a)
		}
		// Flushing the address set drops the stale address after one second.
		time.Sleep(2 * time.Second)
		l.deliver(response(t, nil, []spec{{name: "new.local.", typ: dnsmessage.TypeA, ttl: 120, flush: true, addr: "192.168.1.22"}}), "192.168.1.21:5353")
		synctest.Wait()
		a, _ = col.last()
		if len(a.Addrs) != 1 || a.Addrs[0].Addr() != netip.MustParseAddr("192.168.1.22") {
			t.Errorf("addrs after address flush = %v", a.Addrs)
		}
		_ = stop()
	})
}

func TestLinkFallbackAndErrors(t *testing.T) {
	t.Run("listen failure falls back to one-shot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newFakeNet(en0)
			n.failing[linkKey{"en0", false, true}] = net.ErrClosed
			n.failing[linkKey{"en0", true, true}] = net.ErrClosed
			col, stop := run(t, Config{Network: n, Continuous: true, Kinds: []string{"nfs"}})
			synctest.Wait()
			if n.link("en0", false, true) != nil {
				t.Fatal("listening link exists despite failure")
			}
			n.link("en0", false, false).deliver(nfsReply(t, 120), "192.168.1.20:5353")
			synctest.Wait()
			if len(col.all()) == 0 {
				t.Error("no announcement through the ephemeral link")
			}
			_ = stop()
		})
	})
	t.Run("no interface", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			_, stop := run(t, Config{Network: newFakeNet()})
			synctest.Wait()
			if err := stop(); !errors.Is(err, ErrNoInterface) {
				t.Errorf("Run = %v, want ErrNoInterface", err)
			}
		})
	})
	t.Run("interfaces error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			_, stop := run(t, Config{Network: brokenNet{}})
			synctest.Wait()
			if err := stop(); err == nil {
				t.Error("Run succeeded with a broken network")
			}
		})
	})
	t.Run("kinds without service types", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			_, stop := run(t, Config{Network: newFakeNet(en0), Kinds: []string{"upnp"}})
			synctest.Wait()
			if err := stop(); err != nil {
				t.Errorf("Run = %v", err)
			}
		})
	})
}

func TestInterfaceChangesAndDeadLinks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		_, stop := run(t, Config{Network: n})
		synctest.Wait()
		eth := Interface{Name: "en1", Index: 3, Flags: net.FlagUp | net.FlagMulticast, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/24")}}
		n.setIfaces(en0, eth)
		time.Sleep(linkRefresh + time.Second)
		synctest.Wait()
		if n.link("en1", false, false) == nil {
			t.Error("new interface not opened")
		}
		// A link whose socket fails is reopened at the next refresh.
		old := n.link("en0", false, false)
		_ = old.Close()
		synctest.Wait()
		time.Sleep(linkRefresh)
		synctest.Wait()
		if cur := n.link("en0", false, false); cur == old || cur.isClosed() {
			t.Error("dead link not replaced")
		}
		// An interface that disappears is closed.
		en1 := n.link("en1", false, false)
		n.setIfaces(en0)
		time.Sleep(linkRefresh)
		synctest.Wait()
		if !en1.isClosed() {
			t.Error("removed interface still open")
		}
		_ = stop()
	})
}

func TestSelectInterfaces(t *testing.T) {
	t.Parallel()
	up := net.FlagUp | net.FlagMulticast
	all := []Interface{
		{Name: "en0", Flags: up},
		{Name: "lo0", Flags: up | net.FlagLoopback},
		{Name: "down", Flags: net.FlagMulticast},
		{Name: "nomc", Flags: net.FlagUp},
		{Name: "en1", Flags: up},
		{Name: "utun3", Flags: up | net.FlagPointToPoint},
		{Name: "docker0", Flags: up},
	}
	tests := []struct {
		name    string
		names   []string
		virtual bool
		want    []string
	}{
		{"default", nil, false, []string{"en0", "en1"}},
		{"virtual included", nil, true, []string{"en0", "en1", "utun3", "docker0"}},
		{"named virtual", []string{"docker0"}, false, []string{"docker0"}},
		{"named", []string{"en1"}, false, []string{"en1"}},
		{"named loopback allowed", []string{"lo0"}, false, []string{"lo0"}},
		{"named but down", []string{"down"}, false, nil},
		{"unknown", []string{"zz"}, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, i := range selectInterfaces(all, tt.names, tt.virtual) {
				got = append(got, i.Name)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFamilyAndOnLink(t *testing.T) {
	t.Parallel()
	v4only := Interface{Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.2.3/24")}}
	if !hasFamily(v4only, false) || hasFamily(v4only, true) {
		t.Error("hasFamily on an IPv4-only interface")
	}
	if !hasFamily(en0, true) {
		t.Error("link-local IPv6 should make the interface IPv6-capable")
	}
	tests := []struct {
		addr string
		want bool
	}{
		{"192.168.1.77", true},
		{"192.168.2.1", false},
		{"::ffff:192.168.1.77", true},
		{"fe80::abcd", true},
		{"fe80::abcd%en9", true},
		{"2001:db8::1", false},
	}
	for _, tt := range tests {
		if got := onLink(en0, netip.MustParseAddr(tt.addr)); got != tt.want {
			t.Errorf("onLink(%s) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestIPv6Link(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNet(en0)
		col, stop := run(t, Config{Network: n, Continuous: true, NoIPv4: true, Kinds: []string{"nfs"}})
		synctest.Wait()
		if n.link("en0", false, true) != nil {
			t.Error("IPv4 link opened despite NoIPv4")
		}
		l := n.link("en0", true, true)
		l.deliver(nfsReply(t, 120), "[fe80::20]:5353")
		synctest.Wait()
		if len(col.all()) == 0 {
			t.Fatal("no announcement over IPv6")
		}
		// Queries go to the IPv6 group.
		eph := n.link("en0", true, false)
		for _, p := range eph.drain() {
			if p.dst != group6 {
				t.Errorf("query sent to %v, want %v", p.dst, group6)
			}
		}
		_ = stop()
	})
}

func TestSRVTargetOutsideLocal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		target   string
		wantHost string
	}{
		{name: "local name kept", target: "nas.local.", wantHost: "nas.local"},
		{name: "localhost dropped", target: "localhost.", wantHost: ""},
		{name: "address-like name dropped", target: "169.254.169.254.", wantHost: ""},
		{name: "unicast DNS name dropped", target: "corp.example.com.", wantHost: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := newFakeNet(en0)
				col, stop := run(t, Config{Network: n, Continuous: true, Kinds: []string{"nfs"}})
				synctest.Wait()
				l := n.link("en0", false, true)
				const inst = "Music._nfs._tcp.local."
				l.deliver(response(t, []spec{ptr("_nfs._tcp.local.", inst, 120)}, []spec{
					srv(inst, tt.target, 2049, 120),
					txt(inst, 120),
					a4(tt.target, "192.168.1.20", 120),
				}), "192.168.1.20:5353")
				synctest.Wait()
				a, ok := col.last()
				if !ok {
					t.Fatal("no announcement")
				}
				if a.Host != tt.wantHost {
					t.Errorf("Host = %q, want %q", a.Host, tt.wantHost)
				}
				if len(a.Addrs) != 1 || a.Addrs[0] != netip.MustParseAddrPort("192.168.1.20:2049") {
					t.Errorf("Addrs = %v, want the on-link address", a.Addrs)
				}
				_ = stop()
			})
		})
	}
}

func TestLogSkippedVirtual(t *testing.T) {
	t.Parallel()
	up := net.FlagUp | net.FlagMulticast
	all := []Interface{{Name: "en0", Flags: up}, {Name: "utun3", Flags: up | net.FlagPointToPoint}}
	tests := []struct {
		name  string
		cfg   Config
		lines int
	}{
		{"default", Config{}, 1},
		{"virtual included", Config{VirtualInterfaces: true}, 0},
		{"named", Config{Interfaces: []string{"utun3"}}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			tt.cfg.Logger = logx.New(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
			s := &session{cfg: tt.cfg, ctx: context.Background()}
			s.logSkipped(all)
			s.logSkipped(all) // a refresh does not log it again
			got := strings.Count(buf.String(), "skipping virtual interface")
			if got != tt.lines || (tt.lines > 0 && !strings.Contains(buf.String(), "interface=utun3")) {
				t.Errorf("log = %q, want %d line(s)", buf.String(), tt.lines)
			}
		})
	}
}
