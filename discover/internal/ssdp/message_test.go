package ssdp

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseMessage(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", maxHeaderValue+1)
	many := "NOTIFY * HTTP/1.1\r\n" + strings.Repeat("X: y\r\n", maxHeaderLines+1)
	tests := []struct {
		name    string
		in      string
		want    message
		wantErr bool
	}{
		{"response", "HTTP/1.1 200 OK\r\nST: a\r\nUSN: uuid:1::a\r\nLOCATION: http://h/d\r\nCache-Control: max-age = 1800\r\n\r\n",
			message{kind: kindResponse, st: "a", usn: "uuid:1::a", location: "http://h/d", maxAge: 1800 * time.Second}, false},
		{"notify lower-case names", "NOTIFY * HTTP/1.1\nnt: x\nnts: ssdp:alive\n", message{kind: kindNotify, nt: "x", nts: "ssdp:alive"}, false},
		{"search", "M-SEARCH * HTTP/1.1\r\nST: a\r\n\r\n", message{kind: kindSearch, st: "a"}, false},
		{"first header wins", "NOTIFY * HTTP/1.1\r\nNT: a\r\nNT: b\r\n\r\n", message{kind: kindNotify, nt: "a"}, false},
		{"unknown and colonless headers skipped", "NOTIFY * HTTP/1.1\r\nfoo\r\nBar: 1\r\nNT: a\r\n", message{kind: kindNotify, nt: "a"}, false},
		{"body after blank line ignored", "NOTIFY * HTTP/1.1\r\n\r\nNT: a\r\n", message{kind: kindNotify}, false},
		{"max-age with quotes and other directives", "NOTIFY * HTTP/1.1\r\nCACHE-CONTROL: no-cache, max-age=\"60\"\r\n", message{kind: kindNotify, maxAge: time.Minute}, false},
		{"max-age too long", "NOTIFY * HTTP/1.1\r\nCACHE-CONTROL: max-age=99999999999\r\n", message{kind: kindNotify}, false},
		{"max-age not a number", "NOTIFY * HTTP/1.1\r\nCACHE-CONTROL: max-age=x\r\n", message{kind: kindNotify}, false},
		{"max-age empty", "NOTIFY * HTTP/1.1\r\nCACHE-CONTROL: max-age=\r\n", message{kind: kindNotify}, false},
		{"second cache-control ignored", "NOTIFY * HTTP/1.1\r\nCACHE-CONTROL: max-age=5\r\nCACHE-CONTROL: max-age=9\r\n", message{kind: kindNotify, maxAge: 5 * time.Second}, false},
		{"empty", "", message{}, true},
		{"garbage", "\x00\x01\x02", message{}, true},
		{"not 200", "HTTP/1.1 404 Not Found\r\n\r\n", message{}, true},
		{"short status", "HTTP/1.1\r\n", message{}, true},
		{"oversized header value", "NOTIFY * HTTP/1.1\r\nUSN: " + long + "\r\n", message{}, true},
		{"oversized line", "NOTIFY * HTTP/1.1\r\n" + strings.Repeat("a", maxLine+1) + ": b\r\n", message{}, true},
		{"oversized start line", "NOTIFY " + strings.Repeat("a", maxLine+1) + "\r\n", message{}, true},
		{"too many headers", many, message{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseMessage([]byte(tt.in))
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseMessage err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("parseMessage =\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}
}

func TestTTL(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want time.Duration }{
		{0, defaultMaxAge},
		{time.Millisecond, maxAgeFloor},
		{90 * time.Second, 90 * time.Second},
		{1000 * time.Hour, maxAgeCeil},
	}
	for _, tt := range tests {
		if got := ttl(tt.in); got != tt.want {
			t.Errorf("ttl(%v) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestUDNFromUSN(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"uuid:abc::urn:x", "uuid:abc", true},
		{"UUID:abc", "UUID:abc", true},
		{"uuid:", "", false},
		{"", "", false},
		{"urn:abc::x", "", false},
		{"uuid:" + strings.Repeat("a", 300), "", false},
	}
	for _, tt := range tests {
		got, ok := udnFromUSN(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("udnFromUSN(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestCheckLocation(t *testing.T) {
	t.Parallel()
	src := netip.MustParseAddr("192.168.1.20")
	ll := netip.MustParseAddr("fe80::1%en0")
	tests := []struct {
		name string
		loc  string
		src  netip.Addr
		want location
		ok   bool
	}{
		{"ok", "http://192.168.1.20:8200/desc.xml", src, location{"http", 8200, "/desc.xml"}, true},
		{"default http port and root", "http://192.168.1.20", src, location{"http", 80, "/"}, true},
		{"https default port", "https://192.168.1.20/x?a=b", src, location{"https", 443, "/x?a=b"}, true},
		{"uppercase scheme", "HTTP://192.168.1.20:1/", src, location{"http", 1, "/"}, true},
		{"v4-mapped source", "http://192.168.1.20:80/", netip.MustParseAddr("::ffff:192.168.1.20").Unmap(), location{"http", 80, "/"}, true},
		{"ipv6 zone ignored", "http://[fe80::1]:80/d", ll, location{"http", 80, "/d"}, true},
		{"other host", "http://192.168.1.21:80/", src, location{}, false},
		{"loopback target", "http://127.0.0.1:80/", src, location{}, false},
		{"host name refused", "http://nas.local/d", src, location{}, false},
		{"userinfo", "http://u:p@192.168.1.20/", src, location{}, false},
		{"file scheme", "file:///etc/passwd", src, location{}, false},
		{"ftp scheme", "ftp://192.168.1.20/", src, location{}, false},
		{"port zero", "http://192.168.1.20:0/", src, location{}, false},
		{"port overflow", "http://192.168.1.20:70000/", src, location{}, false},
		{"opaque", "http:192.168.1.20", src, location{}, false},
		{"empty", "", src, location{}, false},
		{"bad url", "http://[::1", src, location{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := checkLocation(tt.loc, tt.src)
			if (err == nil) != tt.ok || got != tt.want {
				t.Errorf("checkLocation(%q) = %+v, %v; want %+v ok=%v", tt.loc, got, err, tt.want, tt.ok)
			}
		})
	}
}

func TestFetchURLKeepsZone(t *testing.T) {
	t.Parallel()
	got := fetchURL(netip.MustParseAddr("fe80::1%en0"), location{scheme: "http", port: 80, uri: "/d?x=1"})
	if got != "http://[fe80::1%25en0]:80/d?x=1" {
		t.Errorf("fetchURL = %q", got)
	}
}

func TestSearchRequest(t *testing.T) {
	t.Parallel()
	got := string(searchRequest(netip.MustParseAddrPort("[ff02::c%en0]:1900"), mediaServer1, 2))
	want := "M-SEARCH * HTTP/1.1\r\nHOST: [ff02::c]:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + mediaServer1 + "\r\nUSER-AGENT: github.com/BeatGlow/fs discover\r\n\r\n"
	if got != want {
		t.Errorf("searchRequest =\n%q\nwant\n%q", got, want)
	}
}

func TestLimiter(t *testing.T) {
	t.Parallel()
	l := newLimiter(10)
	now := time.Unix(1000, 0)
	a := netip.MustParseAddr("10.0.0.1")
	n := 0
	for range 100 {
		if l.allow(a, now) {
			n++
		}
	}
	if n != 10 {
		t.Errorf("burst allowed %d, want 10", n)
	}
	if !l.allow(a, now.Add(time.Second)) {
		t.Error("bucket did not refill")
	}
	if !l.allow(netip.MustParseAddr("10.0.0.2"), now) {
		t.Error("other source limited")
	}
	for i := range maxSources + 10 {
		l.allow(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), now)
	}
	if len(l.byIP) > maxSources || l.order.Len() != len(l.byIP) {
		t.Errorf("limiter holds %d sources (list %d), cap %d", len(l.byIP), l.order.Len(), maxSources)
	}
}

func TestOptionsResolved(t *testing.T) {
	t.Parallel()
	o, err := Options{MX: 99}.resolved()
	if err != nil || o.MX != 5 || len(o.Targets) != 2 || o.MaxPacket != defaultMaxPacket || o.Now == nil {
		t.Errorf("resolved() = %+v, %v", o, err)
	}
	o, _ = Options{MX: -3}.resolved()
	if o.MX != 1 {
		t.Errorf("MX = %d, want 1", o.MX)
	}
	for _, bad := range []string{"", "a\r\nb: c", strings.Repeat("a", 300)} {
		if _, err := New(Options{Targets: []string{bad}}); err == nil {
			t.Errorf("New accepted target %q", bad)
		}
	}
}

func FuzzSSDPResponse(f *testing.F) {
	f.Add([]byte(response(mediaServer1, devUSN, devLoc, 1800)))
	f.Add([]byte(notify("ssdp:byebye", mediaServer1, devUSN, devLoc, 0)))
	f.Add([]byte("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\nLOCATION: http://[fe80::1%25en0]:80/\nCACHE-CONTROL: max-age=1\n"))
	f.Fuzz(func(t *testing.T, p []byte) {
		m, err := parseMessage(p)
		if err != nil {
			return
		}
		if m.maxAge < 0 || m.maxAge > 1<<32*time.Second {
			t.Fatalf("max-age %v out of range", m.maxAge)
		}
		if d := ttl(m.maxAge); d < maxAgeFloor || d > maxAgeCeil {
			t.Fatalf("ttl %v out of range", d)
		}
		for _, v := range []string{m.st, m.nt, m.nts, m.usn, m.location} {
			if len(v) > maxHeaderValue || strings.ContainsAny(v, "\r\n") {
				t.Fatalf("bad header value %q", v)
			}
		}
		src := netip.MustParseAddr("192.168.1.20")
		if loc, err := checkLocation(m.location, src); err == nil {
			if loc.port == 0 || !strings.HasPrefix(loc.uri, "/") {
				t.Fatalf("bad location %+v from %q", loc, m.location)
			}
			if u := fetchURL(src, loc); !strings.HasPrefix(u, loc.scheme+"://192.168.1.20:") {
				t.Fatalf("fetch URL %q leaves the source host", u)
			}
		}
		if udn, ok := udnFromUSN(m.usn); ok && (len(udn) > 200 || strings.Contains(udn, "::")) {
			t.Fatalf("bad udn %q", udn)
		}
	})
}
