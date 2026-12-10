package wsd

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParseMessage(t *testing.T) {
	t.Parallel()
	deep := soap(dialect11, "urn:uuid:a", "<wsd:Hello>"+strings.Repeat("<x>", maxXMLDepth)+"</wsd:Hello>")
	var many strings.Builder
	for range maxMatches + 1 {
		many.WriteString("<wsd:ProbeMatch>" + target("urn:e", pubComputerTypes, "") + "</wsd:ProbeMatch>")
	}
	tests := []struct {
		name      string
		in        string
		wantKind  msgKind
		wantID    string
		wantEPR   string
		wantComp  bool
		wantXAddr []string
		wantDial  dialect
		wantErr   bool
	}{
		{"probe matches 1.1", probeMatches(dialect11, "urn:uuid:1", devEPR, pubComputerTypes, "http://10.0.0.5:5357/x http://[fe80::1]:5357/x"),
			kindProbeMatches, "urn:uuid:1", devEPR, true, []string{"http://10.0.0.5:5357/x", "http://[fe80::1]:5357/x"}, dialect11, false},
		{"probe matches 2005/04", probeMatches(dialect05, "urn:uuid:2", devEPR, pubComputerTypes, "http://10.0.0.5:5357/x"),
			kindProbeMatches, "urn:uuid:2", devEPR, true, []string{"http://10.0.0.5:5357/x"}, dialect05, false},
		{"hello", hello(dialect11, "urn:uuid:3", devEPR, pubComputerTypes, "http://10.0.0.5:5357/x"),
			kindHello, "urn:uuid:3", devEPR, true, []string{"http://10.0.0.5:5357/x"}, dialect11, false},
		{"bye", bye(dialect11, "urn:uuid:4", devEPR), kindBye, "urn:uuid:4", devEPR, false, nil, dialect11, false},
		{"printer is not a computer", probeMatches(dialect11, "urn:uuid:5", "urn:uuid:p", "wsdp:PrintDeviceType", "http://10.0.0.6/"),
			kindProbeMatches, "urn:uuid:5", "urn:uuid:p", false, []string{"http://10.0.0.6/"}, dialect11, false},
		{"same local name, wrong namespace", strings.Replace(probeMatches(dialect11, "urn:uuid:6", devEPR, "wsdp:Device pub:Computer", ""), nsPub, "urn:evil", 1),
			kindProbeMatches, "urn:uuid:6", devEPR, false, nil, dialect11, false},
		{"unknown prefix dropped", probeMatches(dialect11, "urn:uuid:7", devEPR, "zz:Computer", ""),
			kindProbeMatches, "urn:uuid:7", devEPR, false, nil, dialect11, false},
		{"no message id", strings.Replace(probeMatches(dialect11, "x", devEPR, "", ""), "<wsa:MessageID>x</wsa:MessageID>", "", 1),
			kindProbeMatches, "", devEPR, false, nil, dialect11, false},
		{"not an envelope", "<a/>", 0, "", "", false, nil, dialect{}, true},
		{"wrong envelope namespace", strings.Replace(bye(dialect11, "i", devEPR), nsSOAP12, "urn:other", 1), 0, "", "", false, nil, dialect{}, true},
		{"unknown body element", soap(dialect11, "i", "<wsd:Resolve/>"), 0, "", "", false, nil, dialect{}, true},
		{"our own probe", string(probeMessage(dialect11, pubComputerTypes, "urn:uuid:x")), 0, "", "", false, nil, dialect{}, true},
		{"empty body", soap(dialect11, "i", ""), 0, "", "", false, nil, dialect{}, true},
		{"too deep", deep, 0, "", "", false, nil, dialect{}, true},
		{"too many matches", soap(dialect11, "i", "<wsd:ProbeMatches>"+many.String()+"</wsd:ProbeMatches>"), 0, "", "", false, nil, dialect{}, true},
		{"too many tokens", soap(dialect11, "i", "<wsd:Hello>"+strings.Repeat("<a/>", maxXMLTokens)+"</wsd:Hello>"), 0, "", "", false, nil, dialect{}, true},
		{"truncated", probeMatches(dialect11, "i", devEPR, "", "")[:200], 0, "", "", false, nil, dialect{}, true},
		{"not xml", "garbage", 0, "", "", false, nil, dialect{}, true},
		{"empty", "", 0, "", "", false, nil, dialect{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m, err := parseMessage([]byte(tt.in))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if m.kind != tt.wantKind || m.id != tt.wantID || m.dialect != tt.wantDial || len(m.matches) != 1 {
				t.Fatalf("message = %+v", m)
			}
			mt := m.matches[0]
			if mt.epr != tt.wantEPR || mt.isComputer() != tt.wantComp || strings.Join(mt.xaddrs, " ") != strings.Join(tt.wantXAddr, " ") {
				t.Errorf("match = %+v, want epr %q computer %v xaddrs %v", mt, tt.wantEPR, tt.wantComp, tt.wantXAddr)
			}
		})
	}
}

func TestParseMessageQueries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"our own probe 1.1", string(probeMessage(dialect11, pubComputerTypes, "urn:uuid:x")), errQuery},
		{"our own probe 2005/04", string(probeMessage(dialect05, "wsdp:Device", "urn:uuid:y")), errQuery},
		{"resolve", string(resolveMessage(dialect11, devEPR, "urn:uuid:z")), errQuery},
		{"unknown body element", soap(dialect11, "i", "<wsd:Hello2/>"), errMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseMessage([]byte(tt.in)); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseMessageDefaultNamespaceAndLimits(t *testing.T) {
	t.Parallel()
	// Types resolved through a default namespace declared on the element.
	in := soap(dialect11, "urn:uuid:1", `<wsd:Hello><wsa:EndpointReference><wsa:Address>urn:e</wsa:Address></wsa:EndpointReference><wsd:Types xmlns:q="`+nsPub+`">q:Computer</wsd:Types></wsd:Hello>`)
	m, err := parseMessage([]byte(in))
	if err != nil || !m.matches[0].isComputer() {
		t.Errorf("parseMessage = %+v, %v", m, err)
	}
	// Oversized EPR is not taken; many types and xaddrs are capped.
	big := strings.Repeat("a", maxText+1)
	var types, xaddrs strings.Builder
	for range maxTypes + 5 {
		types.WriteString("wsdp:Device ")
	}
	for range maxXAddrs + 5 {
		xaddrs.WriteString("http://10.0.0.5/ ")
	}
	in = hello(dialect11, "urn:uuid:2", big, types.String(), xaddrs.String()+big)
	m, err = parseMessage([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if mt := m.matches[0]; mt.epr != "" || len(mt.types) != maxTypes || len(mt.xaddrs) != maxXAddrs {
		t.Errorf("limits not applied: epr %d bytes, %d types, %d xaddrs", len(mt.epr), len(mt.types), len(mt.xaddrs))
	}
}

func TestPickXAddr(t *testing.T) {
	t.Parallel()
	src := netip.MustParseAddr("10.0.0.5")
	tests := []struct {
		name string
		in   []string
		src  netip.Addr
		want xaddr
		ok   bool
	}{
		{"match", []string{"http://10.0.0.5:5357/uuid"}, src, xaddr{"http", 5357, "/uuid"}, true},
		{"first matching one wins", []string{"http://10.0.0.9/a", "http://10.0.0.5/b", "http://10.0.0.5/c"}, src, xaddr{"http", 80, "/b"}, true},
		{"https default port", []string{"https://10.0.0.5"}, src, xaddr{"https", 443, "/"}, true},
		{"ipv6 zone ignored", []string{"http://[fe80::1]:5357/x?y=1"}, netip.MustParseAddr("fe80::1%en0"), xaddr{"http", 5357, "/x?y=1"}, true},
		{"other host", []string{"http://10.0.0.6:5357/x"}, src, xaddr{}, false},
		{"host name", []string{"http://desktop.local:5357/x"}, src, xaddr{}, false},
		{"userinfo", []string{"http://u@10.0.0.5/x"}, src, xaddr{}, false},
		{"wrong scheme", []string{"ftp://10.0.0.5/x", "file:///x"}, src, xaddr{}, false},
		{"bad port", []string{"http://10.0.0.5:0/x", "http://10.0.0.5:99999/x"}, src, xaddr{}, false},
		{"opaque and garbage", []string{"http:10.0.0.5", "%%%", "http://[::1"}, src, xaddr{}, false},
		{"none", nil, src, xaddr{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := pickXAddr(tt.in, tt.src)
			if ok != tt.ok || got != tt.want {
				t.Errorf("pickXAddr = %+v, %v; want %+v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestParseComputer(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, host, domain string }{
		{"DESKTOP-1/Workgroup:WORKGROUP", "DESKTOP-1", "WORKGROUP"},
		{"nas/Domain:corp.example.com", "nas", "corp.example.com"},
		{"nas/Other:x", "nas", ""},
		{"nas", "nas", ""},
		{"nas/", "nas", ""},
		{"na s/Workgroup:WG", "", "WG"},
		{"nas.example.com/Workgroup:WG", "", "WG"}, // a dotted name is no bare host name
		{"nas/Workgroup:W G", "nas", ""},
		{"nas/Workgroup:", "nas", ""},
		{"a@b/Domain:x", "", "x"},
		{"", "", ""},
		{strings.Repeat("a", 300) + "/Workgroup:WG", "", "WG"},
	}
	for _, tt := range tests {
		host, domain := parseComputer(tt.in)
		if host != tt.host || domain != tt.domain {
			t.Errorf("parseComputer(%q) = %q, %q; want %q, %q", tt.in, host, domain, tt.host, tt.domain)
		}
	}
}

func TestParseMetadata(t *testing.T) {
	t.Parallel()
	md, err := parseMetadata(strings.NewReader(metadataXML("PC/Workgroup:WG")))
	want := metadata{computer: "PC/Workgroup:WG", friendlyName: "Desktop", manufacturer: "Microsoft", modelName: "Windows 11"}
	if err != nil || md != want {
		t.Errorf("parseMetadata = %+v, %v; want %+v", md, err, want)
	}
	for name, in := range map[string]string{
		"truncated": "<a><b>", "garbage": "<<<", "deep": strings.Repeat("<a>", maxXMLDepth*2+1),
		"too many tokens": "<a>" + strings.Repeat("<b/>", maxMetaTokens),
	} {
		if _, err := parseMetadata(strings.NewReader(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if md, err := parseMetadata(strings.NewReader("")); err != nil || md != (metadata{}) {
		t.Errorf("empty = %+v, %v", md, err)
	}
	if got := clean("ééé\x00 ", 3); got != "é" {
		t.Errorf("clean = %q", got)
	}
}

func TestBuiltMessages(t *testing.T) {
	t.Parallel()
	p := string(probeMessage(dialect05, "wsdp:Device pub:Computer", "urn:uuid:abc"))
	for _, want := range []string{"<d:Probe><d:Types>wsdp:Device pub:Computer</d:Types></d:Probe>", nsDiscovery05 + "/Probe", "urn:uuid:abc", dialect05.to} {
		if !strings.Contains(p, want) {
			t.Errorf("probe lacks %q:\n%s", want, p)
		}
	}
	g := string(getMessage(dialect11, "urn:uuid:a<b", "urn:uuid:id"))
	for _, want := range []string{actionGet, "<a:To>urn:uuid:a&lt;b</a:To>", dialect11.anonymous, "<s:Body></s:Body>"} {
		if !strings.Contains(g, want) {
			t.Errorf("get lacks %q:\n%s", want, g)
		}
	}
	id := newMessageID()
	if len(id) != len("urn:uuid:")+36 || id == newMessageID() {
		t.Errorf("newMessageID = %q", id)
	}
}

func TestIDSet(t *testing.T) {
	t.Parallel()
	s := newIDSet(2)
	if !s.add("a") || s.add("a") || !s.add("b") || !s.add("c") {
		t.Fatal("unexpected add results")
	}
	if !s.add("a") { // "a" was evicted by "c"
		t.Error("oldest id was not evicted")
	}
}

func TestOptions(t *testing.T) {
	t.Parallel()
	o, err := Options{}.resolved()
	if err != nil || len(o.Types) != 1 || o.TTL != defaultTTL || o.MaxPacket != defaultMaxPacket || o.Now == nil {
		t.Errorf("resolved() = %+v, %v", o, err)
	}
	for _, bad := range []string{"", "  ", "novalue", "a:b<", "x:y z", "p:" + strings.Repeat("a", 300), "1a:b", "a:b:c"} {
		if _, err := New(Options{Types: []string{bad}}); err == nil {
			t.Errorf("New accepted types %q", bad)
		}
	}
	if _, err := New(Options{Types: []string{"wsdp:Device", "pub:Computer"}}); err != nil {
		t.Errorf("New rejected valid types: %v", err)
	}
}

func FuzzWSDMessage(f *testing.F) {
	f.Add(probeMatches(dialect11, "urn:uuid:1", devEPR, pubComputerTypes, "http://10.0.0.5:5357/x"))
	f.Add(probeMatches(dialect05, "urn:uuid:1", devEPR, pubComputerTypes, "http://[fe80::1]:5357/x"))
	f.Add(hello(dialect11, "urn:uuid:1", devEPR, pubComputerTypes, ""))
	f.Add(bye(dialect11, "urn:uuid:1", devEPR))
	f.Add(metadataXML("PC/Workgroup:WG"))
	f.Fuzz(func(t *testing.T, s string) {
		src := netip.MustParseAddr("10.0.0.5")
		if m, err := parseMessage([]byte(s)); err == nil {
			if len(m.matches) > maxMatches || len(m.id) > maxText {
				t.Fatalf("limits broken: %+v", m)
			}
			for _, mt := range m.matches {
				if len(mt.epr) > maxText || len(mt.types) > maxTypes || len(mt.xaddrs) > maxXAddrs {
					t.Fatalf("limits broken: %+v", mt)
				}
				if x, ok := pickXAddr(mt.xaddrs, src); ok && (x.port == 0 || !strings.HasPrefix(x.uri, "/")) {
					t.Fatalf("bad xaddr %+v", x)
				}
			}
		}
		if md, err := parseMetadata(strings.NewReader(s)); err == nil {
			host, domain := parseComputer(md.computer)
			if (host != "" && !isHostName(host)) || (domain != "" && !isHostName(domain)) {
				t.Fatalf("unsafe names %q %q", host, domain)
			}
		}
	})
}

func TestResolveMessageRoundTrip(t *testing.T) {
	p := string(resolveMessage(dialect05, "urn:uuid:a&b", "urn:uuid:abc"))
	for _, want := range []string{nsDiscovery05 + "/Resolve", "<a:Address>urn:uuid:a&amp;b</a:Address>", "<d:Resolve>"} {
		if !strings.Contains(p, want) {
			t.Errorf("resolve lacks %q: %s", want, p)
		}
	}
	m, err := parseMessage([]byte(resolveMatches("urn:uuid:r", devEPR, devXAddr)))
	if err != nil || m.kind != kindResolveMatches || len(m.matches) != 1 || m.matches[0].epr != devEPR || len(m.matches[0].xaddrs) != 1 {
		t.Errorf("parse = %+v, %v", m, err)
	}
}
