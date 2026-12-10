package wsd

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Namespaces and well-known values.
const (
	nsDiscovery11 = "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"
	nsDiscovery05 = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
	nsAddr05      = "http://www.w3.org/2005/08/addressing"
	nsAddr04      = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
	nsSOAP12      = "http://www.w3.org/2003/05/soap-envelope"
	nsDevprof     = "http://schemas.xmlsoap.org/ws/2006/02/devprof"
	nsPub         = "http://schemas.microsoft.com/windows/pub/2005/07"
	actionGet     = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get"
)

// dialect is one version of the WS-Discovery message set.
type dialect struct {
	discovery string // namespace of Probe, Hello, ...
	addr      string // WS-Addressing namespace
	to        string // To URI of multicast messages
	anonymous string // anonymous ReplyTo address
}

var (
	dialect11 = dialect{nsDiscovery11, nsAddr05, "urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01", "http://www.w3.org/2005/08/addressing/anonymous"}
	dialect05 = dialect{nsDiscovery05, nsAddr04, "urn:schemas-xmlsoap-org:ws:2005:04:discovery", "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"}
)

func dialectOf(discoveryNS string) dialect {
	if discoveryNS == nsDiscovery05 {
		return dialect05
	}
	return dialect11
}

// newMessageID returns a urn:uuid: message identifier.
func newMessageID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (Go 1.24+)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return "urn:uuid:" + h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func envelope(d dialect, action, to, id, extraHeader, body string) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	b.WriteString(`<s:Envelope xmlns:s="` + nsSOAP12 + `" xmlns:a="` + d.addr + `" xmlns:d="` + d.discovery + `" xmlns:wsdp="` + nsDevprof + `" xmlns:pub="` + nsPub + `">`)
	b.WriteString("<s:Header><a:To>")
	_ = xml.EscapeText(&b, []byte(to))
	b.WriteString("</a:To><a:Action>" + action + "</a:Action><a:MessageID>" + id + "</a:MessageID>" + extraHeader + "</s:Header>")
	b.WriteString("<s:Body>" + body + "</s:Body></s:Envelope>")
	return []byte(b.String())
}

// probeMessage builds a multicast Probe asking for the given Types.
func probeMessage(d dialect, types, id string) []byte {
	var t strings.Builder
	_ = xml.EscapeText(&t, []byte(types))
	return envelope(d, d.discovery+"/Probe", d.to, id, "", "<d:Probe><d:Types>"+t.String()+"</d:Types></d:Probe>")
}

// getMessage builds a WS-Transfer Get for the device with endpoint address
// epr.
func getMessage(d dialect, epr, id string) []byte {
	reply := "<a:ReplyTo><a:Address>" + d.anonymous + "</a:Address></a:ReplyTo>"
	return envelope(d, actionGet, epr, id, reply, "")
}

type msgKind uint8

const (
	kindProbeMatches msgKind = iota + 1
	kindHello
	kindBye
	kindResolveMatches
)

// Limits on one parsed message.
const (
	maxXMLDepth  = 24
	maxXMLTokens = 4000
	maxMatches   = 8
	maxTypes     = 16
	maxXAddrs    = 8
	maxText      = 512
)

type qname struct{ ns, local string }

// match is one target service named in a message.
type match struct {
	epr    string
	types  []qname
	xaddrs []string
}

func (m match) isComputer() bool {
	for _, t := range m.types {
		if t.ns == nsPub && t.local == "Computer" {
			return true
		}
	}
	return false
}

type message struct {
	kind    msgKind
	dialect dialect
	id      string // MessageID, may be empty
	matches []match
}

var errMessage = errors.New("wsd: unusable message")

// errQuery marks a Probe or Resolve: a query from another client, or our own
// multicast echoed back by a second interface on the same subnet. It is
// skipped without logging.
var errQuery = errors.New("wsd: query, not a reply")

// resolveMessage builds a Resolve for the endpoint address epr. A
// ProbeMatch may omit XAddrs (Samba wsdd does); the host then has to be
// resolved to learn where its metadata is.
func resolveMessage(d dialect, epr, id string) []byte {
	var t strings.Builder
	_ = xml.EscapeText(&t, []byte(epr))
	return envelope(d, d.discovery+"/Resolve", d.to, id, "",
		"<d:Resolve><a:EndpointReference><a:Address>"+t.String()+"</a:Address></a:EndpointReference></d:Resolve>")
}

// parseMessage reads a SOAP envelope holding ProbeMatches, ResolveMatches, Hello or Bye
// with a token loop. Probe and Resolve, including our own multicast seen on
// a shared socket, give errQuery; anything else gives errMessage.
func parseMessage(p []byte) (message, error) {
	var msg message
	dec := xml.NewDecoder(strings.NewReader(string(p)))
	var path []string       // local names of open elements
	var scopes []scopeFrame // xmlns declarations in scope
	var cur *match
	var text []byte
	for tokens := 0; ; tokens++ {
		if tokens > maxXMLTokens {
			return msg, errMessage
		}
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return msg, errMessage
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(path) >= maxXMLDepth {
				return msg, errMessage
			}
			path = append(path, t.Name.Local)
			scopes = append(scopes, newScope(t.Attr))
			text = text[:0]
			if len(path) == 1 && (t.Name.Local != "Envelope" || t.Name.Space != nsSOAP12) {
				return msg, errMessage
			}
			if len(path) == 3 && path[1] == "Body" && msg.kind == 0 {
				switch t.Name.Local {
				case "ProbeMatches":
					msg.kind = kindProbeMatches
				case "Hello":
					msg.kind = kindHello
				case "Bye":
					msg.kind = kindBye
				case "ResolveMatches":
					msg.kind = kindResolveMatches
				case "Probe", "Resolve":
					return msg, errQuery
				default:
					return msg, errMessage
				}
				msg.dialect = dialectOf(t.Name.Space)
				if msg.kind == kindHello || msg.kind == kindBye {
					msg.matches = append(msg.matches, match{})
					cur = &msg.matches[0]
				}
			}
			if len(path) == 4 && (path[3] == "ProbeMatch" && msg.kind == kindProbeMatches ||
				path[3] == "ResolveMatch" && msg.kind == kindResolveMatches) {
				if len(msg.matches) >= maxMatches {
					return msg, errMessage
				}
				msg.matches = append(msg.matches, match{})
				cur = &msg.matches[len(msg.matches)-1]
			}
		case xml.CharData:
			if len(text) < maxText*(maxTypes+1) {
				text = append(text, t...)
			}
		case xml.EndElement:
			name, depth := t.Name.Local, len(path)
			s := strings.TrimSpace(string(text))
			switch {
			case depth == 3 && path[1] == "Header" && name == "MessageID" && len(s) <= maxText:
				msg.id = s
			case cur != nil && name == "Address" && parentIs(path, "EndpointReference") && cur.epr == "" && len(s) <= maxText:
				cur.epr = s
			case cur != nil && name == "Types" && cur.types == nil:
				cur.types = resolveTypes(s, scopes)
			case cur != nil && name == "XAddrs" && cur.xaddrs == nil:
				cur.xaddrs = splitXAddrs(s)
			}
			text = text[:0]
			path = path[:len(path)-1]
			scopes = scopes[:len(scopes)-1]
		}
	}
	if msg.kind == 0 {
		return msg, errMessage
	}
	return msg, nil
}

func parentIs(path []string, name string) bool {
	return len(path) >= 2 && path[len(path)-2] == name
}

// scopeFrame holds the xmlns declarations of one element.
type scopeFrame map[string]string

func newScope(attrs []xml.Attr) scopeFrame {
	var f scopeFrame
	for _, a := range attrs {
		switch {
		case a.Name.Space == "xmlns":
			if f == nil {
				f = scopeFrame{}
			}
			f[a.Name.Local] = a.Value
		case a.Name.Space == "" && a.Name.Local == "xmlns":
			if f == nil {
				f = scopeFrame{}
			}
			f[""] = a.Value
		}
	}
	return f
}

// resolveTypes splits a QName list and resolves each prefix against the
// declarations in scope. Words with an unknown prefix are dropped.
func resolveTypes(s string, scopes []scopeFrame) []qname {
	var out []qname
	for _, w := range strings.Fields(s) {
		if len(out) >= maxTypes {
			break
		}
		prefix, local, ok := strings.Cut(w, ":")
		if !ok {
			prefix, local = "", w
		}
		for i := len(scopes) - 1; i >= 0; i-- {
			if ns, found := scopes[i][prefix]; found {
				out = append(out, qname{ns, local})
				break
			}
		}
	}
	return out
}

func splitXAddrs(s string) []string {
	var out []string
	for _, w := range strings.Fields(s) {
		if len(out) >= maxXAddrs {
			break
		}
		if len(w) <= maxText {
			out = append(out, w)
		}
	}
	return out
}

// xaddr is an XAddrs entry that passed the same-host rule.
type xaddr struct {
	scheme string
	port   uint16
	uri    string
}

// pickXAddr returns the first XAddrs entry that is an http or https URL
// without userinfo whose host is the IP literal src (zones ignored). Host
// names are refused, not resolved.
func pickXAddr(xaddrs []string, src netip.Addr) (xaddr, bool) {
	for _, raw := range xaddrs {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.Opaque != "" {
			continue
		}
		scheme, def := strings.ToLower(u.Scheme), "80"
		switch scheme {
		case "http":
		case "https":
			def = "443"
		default:
			continue
		}
		host, err := netip.ParseAddr(u.Hostname())
		if err != nil || host.WithZone("") != src.WithZone("") {
			continue
		}
		ps := u.Port()
		if ps == "" {
			ps = def
		}
		port, err := strconv.ParseUint(ps, 10, 16)
		if err != nil || port == 0 {
			continue
		}
		uri := u.RequestURI()
		if !strings.HasPrefix(uri, "/") {
			uri = "/"
		}
		return xaddr{scheme, uint16(port), uri}, true
	}
	return xaddr{}, false
}
