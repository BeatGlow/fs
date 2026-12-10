package mdns

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/BeatGlow/fs/discover/internal/registry"
)

func TestParseTXT(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []string
		max  int
		want map[string]string
	}{
		{"pairs", []string{"path=/a", "u=bob"}, 4096, map[string]string{"path": "/a", "u": "bob"}},
		{"boolean key", []string{"flag"}, 4096, map[string]string{"flag": ""}},
		{"first equals splits", []string{"k=a=b"}, 4096, map[string]string{"k": "a=b"}},
		{"keys are case-insensitive, first wins", []string{"Path=/one", "PATH=/two"}, 4096, map[string]string{"path": "/one"}},
		{"empty and nameless strings ignored", []string{"", "=x", "ok=1"}, 4096, map[string]string{"ok": "1"}},
		{"non-printable key ignored", []string{"a\x01b=1", "é=2", "good=3"}, 4096, map[string]string{"good": "3"}},
		{"overlong key ignored", []string{strings.Repeat("k", 65) + "=1", "ok=1"}, 4096, map[string]string{"ok": "1"}},
		{"value capped", []string{"v=" + strings.Repeat("x", 300)}, 4096, map[string]string{"v": strings.Repeat("x", 255)}},
		{"byte budget", []string{"a=1234567890", "b=1234567890", "c=1"}, 15, map[string]string{"a": "1234567890"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := parseTXT(tt.in, tt.max)
			if !maps.Equal(got, tt.want) {
				t.Errorf("parseTXT = %v, want %v", got, tt.want)
			}
		})
	}
	many := make([]string, 100)
	for i := range many {
		many[i] = "k" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + "=1"
	}
	if got := parseTXT(many, 1<<20); len(got) != maxTXTEntries {
		t.Errorf("%d entries kept, want %d", len(got), maxTXTEntries)
	}
}

func TestTextHelpers(t *testing.T) {
	t.Parallel()
	if got := cleanText("hello", 10); got != "hello" {
		t.Errorf("cleanText = %q", got)
	}
	for _, bad := range []string{"a\x00b", "a\nb", "a\x7fb", "\xff", strings.Repeat("x", 11)} {
		if got := cleanText(bad, 10); got != "" {
			t.Errorf("cleanText(%q) = %q, want empty", bad, got)
		}
	}
	paths := map[string]string{"": "", "/a/b": "/a/b", "a": "/a", "/a/../b": "", "../x": "", "/a\x00": "", "/" + strings.Repeat("x", maxPathLen): ""}
	for in, want := range paths {
		if got := txtPath(in); got != want {
			t.Errorf("txtPath(%q) = %q, want %q", in, got, want)
		}
	}
	vols := adiskVolumes(map[string]string{"dk0": "adVN=Data,adVF=0x82", "dk1": "adVF=0x1", "dk": "adVN=Bad", "sys": "adVN=NotADisk", "dk2": "adVN=\x01"})
	if want := map[string]string{"adisk.dk0": "Data"}; !maps.Equal(vols, want) {
		t.Errorf("adiskVolumes = %v, want %v", vols, want)
	}
	if got := asciiLower("MiXeD é"); got != "mixed é" {
		t.Errorf("asciiLower = %q", got)
	}
	attrs := attrsFrom(map[string]string{"p": "secret", "x": "1"})
	if _, ok := attrs["p"]; ok || attrs["x"] != "1" {
		t.Errorf("attrsFrom = %v", attrs)
	}
}

func TestWantedTypes(t *testing.T) {
	t.Parallel()
	names := func(ts []svcType) []string {
		var out []string
		for _, t := range ts {
			out = append(out, t.name)
		}
		return out
	}
	if got := wantedTypes(nil); len(got) != len(allTypes) {
		t.Errorf("default types = %v", names(got))
	}
	got := names(wantedTypes([]string{"nfs"}))
	if want := []string{"_nfs._tcp.local.", "_adisk._tcp.local.", "_device-info._tcp.local."}; !slices.Equal(got, want) {
		t.Errorf("nfs types = %v, want %v", got, want)
	}
	if got := wantedTypes([]string{"upnp"}); got != nil {
		t.Errorf("upnp types = %v, want none", names(got))
	}
}

func TestInstanceLabel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		full, typ, want string
		ok              bool
	}{
		{"Music._nfs._tcp.local.", "_nfs._tcp.local.", "Music", true},
		{"MUSIC._NFS._TCP.local.", "_nfs._tcp.local.", "MUSIC", true},
		{"My.Server v2._nfs._tcp.local.", "_nfs._tcp.local.", "My.Server v2", true},
		{"._nfs._tcp.local.", "_nfs._tcp.local.", "", false},
		{"Music._smb._tcp.local.", "_nfs._tcp.local.", "", false},
		{"Music._nfs._tcp.local", "_nfs._tcp.local.", "", false},
	}
	for _, tt := range tests {
		got, ok := instanceLabel(tt.full, tt.typ)
		if got != tt.want || ok != tt.ok {
			t.Errorf("instanceLabel(%q) = %q, %v; want %q, %v", tt.full, got, ok, tt.want, tt.ok)
		}
	}
}

func TestBuildQueries(t *testing.T) {
	t.Parallel()
	qs := []question{{"_nfs._tcp.local.", dnsmessage.TypePTR}, {"bad name with spaces " + strings.Repeat("x", 300), dnsmessage.TypeA}}
	known := []knownAnswer{
		{"_nfs._tcp.local.", "a._nfs._tcp.local.", 100},
		{"_smb._tcp.local.", "b._smb._tcp.local.", 100}, // not asked, left out
	}
	msgs := buildQueries(qs, known)
	if len(msgs) != 1 {
		t.Fatalf("%d messages, want 1", len(msgs))
	}
	var p dnsmessage.Parser
	h, err := p.Start(msgs[0])
	if err != nil || h.Response {
		t.Fatalf("not a query: %v %+v", err, h)
	}
	got, _ := p.AllQuestions()
	if len(got) != 1 || got[0].Name.String() != "_nfs._tcp.local." {
		t.Errorf("questions = %v, want only the valid one", got)
	}
	if answers, _ := p.AllAnswers(); len(answers) != 1 {
		t.Errorf("%d known answers, want 1", len(answers))
	}
	if msgs := buildQueries([]question{{strings.Repeat("a", 300), dnsmessage.TypeA}}, nil); len(msgs) != 0 {
		t.Errorf("invalid name produced %d messages", len(msgs))
	}
	// Many questions split over several packets, each under the size cap.
	var many []question
	for i := range 60 {
		many = append(many, question{strings.Repeat(string(rune('a'+i%26)), 40) + ".local.", dnsmessage.TypeA})
	}
	var manyKnown []knownAnswer
	for range 100 {
		manyKnown = append(manyKnown, knownAnswer{many[0].name, strings.Repeat("z", 50) + "._x._tcp.local.", 100})
	}
	msgs = buildQueries(many, manyKnown)
	if len(msgs) < 2 {
		t.Errorf("%d packets for 60 questions, want several", len(msgs))
	}
	for _, m := range msgs {
		if len(m) > maxQuerySize {
			t.Errorf("packet of %d bytes exceeds %d", len(m), maxQuerySize)
		}
	}
}

func TestOneShotQueries(t *testing.T) {
	t.Parallel()
	qs := []question{
		{"_smb._tcp.local.", dnsmessage.TypePTR},
		{"bad name " + strings.Repeat("x", 300), dnsmessage.TypePTR},
		{"nas.local.", dnsmessage.TypeA},
	}
	msgs := oneShotQueries(qs)
	if len(msgs) != 2 {
		t.Fatalf("%d messages, want one per valid question", len(msgs))
	}
	var got []question
	for _, m := range msgs {
		var p dnsmessage.Parser
		h, err := p.Start(m)
		if err != nil || h.Response {
			t.Fatalf("not a query: %v %+v", err, h)
		}
		mq, _ := p.AllQuestions()
		if len(mq) != 1 {
			t.Fatalf("%d questions in one message, want 1", len(mq))
		}
		got = append(got, question{mq[0].Name.String(), mq[0].Type})
		if answers, _ := p.AllAnswers(); len(answers) != 0 {
			t.Errorf("%d known answers in a one-shot query, want 0", len(answers))
		}
	}
	if want := []question{qs[0], qs[2]}; !slices.Equal(got, want) {
		t.Errorf("questions = %v, want %v", got, want)
	}
}

func TestParseResponseLimits(t *testing.T) {
	t.Parallel()
	msg := nfsReply(t, 120)
	if recs, ok := parseResponse(msg, 100); !ok || len(recs) != 5 {
		t.Fatalf("parseResponse = %d records, %v; want 5, true", len(recs), ok)
	}
	// Ordered PTR first, then SRV/TXT, then addresses.
	recs, _ := parseResponse(msg, 100)
	order := []dnsmessage.Type{recs[0].typ, recs[1].typ, recs[2].typ}
	if order[0] != dnsmessage.TypePTR || order[1] != dnsmessage.TypeSRV || order[2] != dnsmessage.TypeTXT {
		t.Errorf("record order = %v", order)
	}
	if recs, _ := parseResponse(msg, 2); len(recs) > 2 {
		t.Errorf("record cap ignored: %d records", len(recs))
	}
	// A TTL with the top bit set means zero; TTLs are capped.
	r := response(t, []spec{ptr("_nfs._tcp.local.", "a._nfs._tcp.local.", 1<<31+5), ptr("_nfs._tcp.local.", "b._nfs._tcp.local.", 999999)}, nil)
	recs, _ = parseResponse(r, 10)
	if recs[0].ttl != 0 || recs[1].ttl != maxTTL {
		t.Errorf("ttls = %d, %d; want 0, %d", recs[0].ttl, recs[1].ttl, maxTTL)
	}
	// Records of other classes and types are skipped, the rest kept.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	_ = b.StartQuestions()
	_ = b.StartAnswers()
	_ = b.UnknownResource(dnsmessage.ResourceHeader{Name: mustName("x.local."), Type: 99, Class: dnsmessage.ClassINET}, dnsmessage.UnknownResource{Type: 99, Data: []byte{1}})
	_ = b.PTRResource(dnsmessage.ResourceHeader{Name: mustName("_nfs._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassCHAOS}, dnsmessage.PTRResource{PTR: mustName("a._nfs._tcp.local.")})
	_ = b.PTRResource(dnsmessage.ResourceHeader{Name: mustName("_nfs._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}, dnsmessage.PTRResource{PTR: mustName("b._nfs._tcp.local.")})
	mixed, _ := b.Finish()
	if recs, ok := parseResponse(mixed, 10); !ok || len(recs) != 1 || recs[0].ptr != "b._nfs._tcp.local." {
		t.Errorf("mixed message gave %+v, %v", recs, ok)
	}
	// Non-zero response code and opcode are rejected.
	for _, flags := range [][2]byte{{0x84, 0x05}, {0xA4, 0x00}} { // RCODE 5, opcode 4
		bad := slices.Clone(msg)
		bad[2], bad[3] = flags[0], flags[1]
		if _, ok := parseResponse(bad, 10); ok {
			t.Errorf("accepted header flags %#x", flags)
		}
	}
	// A truncated message yields what came before the break.
	if recs, ok := parseResponse(msg[:len(msg)-10], 100); !ok || len(recs) == 0 {
		t.Errorf("truncated message gave %d records, %v", len(recs), ok)
	}
}

func TestSRVTieBreak(t *testing.T) {
	t.Parallel()
	cur := &srvRec{prio: 5, weight: 10}
	lower := &record{srv: dnsmessage.SRVResource{Priority: 1, Weight: 0}}
	heavier := &record{srv: dnsmessage.SRVResource{Priority: 5, Weight: 20}}
	lighter := &record{srv: dnsmessage.SRVResource{Priority: 5, Weight: 1}}
	if !better(lower, cur) || !better(heavier, cur) || better(lighter, cur) {
		t.Error("better() does not follow RFC 2782 ordering")
	}
}

func TestMaybeAskBackoff(t *testing.T) {
	t.Parallel()
	c := newCache(&Config{MaxInstances: 4, MaxInterval: 8 * time.Second}, nil, nil)
	q := question{"x.local.", dnsmessage.TypeA}
	now := time.Unix(0, 0)
	var wake time.Time
	var at []time.Duration
	for d := time.Duration(0); d <= 40*time.Second; d += 500 * time.Millisecond {
		if c.maybeAsk(q, now.Add(d), &wake) {
			at = append(at, d)
		}
	}
	want := []time.Duration{0, 1 * time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second, 23 * time.Second, 31 * time.Second, 39 * time.Second}
	if !slices.Equal(at, want) {
		t.Errorf("asked at %v, want %v", at, want)
	}
	if wake.IsZero() {
		t.Error("a deferred question did not set a wake time")
	}
}

func TestAddrOrdering(t *testing.T) {
	t.Parallel()
	c := newCache(&Config{MaxInstances: 4, MaxTXTBytes: 100}, nil, nil)
	h := &host{}
	for _, a := range []struct {
		addr   string
		onLink bool
	}{
		{"fe80::1%en0", true},
		{"fd00::7", false},
		{"10.1.2.3", false},
		{"169.254.1.1", true},
		{"2001:db8::5", true},
		{"192.168.1.5", true},
	} {
		h.addrs = append(h.addrs, &addrRec{addr: netip.MustParseAddr(a.addr), onLink: a.onLink})
	}
	var got []string
	for _, ap := range c.addrPorts(h, 80) {
		got = append(got, ap.Addr().String())
	}
	want := []string{"192.168.1.5", "2001:db8::5", "10.1.2.3", "fd00::7", "169.254.1.1", "fe80::1%en0"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}

func TestSourceAndConfigDefaults(t *testing.T) {
	t.Parallel()
	b := New(Config{})
	if b.Source() != source {
		t.Errorf("Source = %q", b.Source())
	}
	c := b.cfg
	if c.MaxInterval != defaultMaxInterval || c.MaxPacket != defaultMaxPacket || c.MaxInstances != defaultMaxInstances ||
		c.MaxTXTBytes != defaultMaxTXTBytes || c.SourceRate != defaultSourceRate || c.Network == nil {
		t.Errorf("defaults = %+v", c)
	}
}

func FuzzMDNSResponse(f *testing.F) {
	for _, ttl := range []uint32{0, 120} {
		f.Add(nfsReply(f, ttl))
	}
	f.Add([]byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, 0})
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, data []byte) {
		recs, _ := parseResponse(data, 512)
		if len(recs) > 512 {
			t.Fatalf("%d records returned past the cap", len(recs))
		}
		cfg := Config{MaxInstances: 8, MaxTXTBytes: 512, MaxInterval: time.Second}.resolved()
		var announced int
		c := newCache(&cfg, allTypes, func(registry.Announcement) { announced++ })
		now := time.Unix(1e6, 0)
		ifc := en0
		c.ingest(recs, ifc, 0, now)
		qs, _ := c.advance(now)
		_ = buildQueries(qs, c.knownAnswers(now))
		c.advance(now.Add(time.Hour))
		if len(c.inst) > cfg.MaxInstances || len(c.hosts) > 2*cfg.MaxInstances {
			t.Fatalf("limits exceeded: %d instances, %d hosts", len(c.inst), len(c.hosts))
		}
		for _, h := range c.hosts {
			if len(h.addrs) > maxAddrs {
				t.Fatalf("%d addresses on one host", len(h.addrs))
			}
		}
	})
}

func TestDeviceModel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in, want string
	}{
		{"MacPro7,1@ECOLOR=226,226,224", "MacPro7,1"},
		{"TimeCapsule8,119", "TimeCapsule8,119"},
		{"@ECOLOR=1,2,3", ""},
		{"", ""},
	}
	for _, tt := range tests {
		if got := deviceModel(tt.in); got != tt.want {
			t.Errorf("deviceModel(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
