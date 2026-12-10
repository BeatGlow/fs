package wsd

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/httpx"
)

type inPkt struct {
	data []byte
	src  netip.AddrPort
}

type sentPkt struct {
	data string
	dest netip.AddrPort
}

// fakeConn is an in-memory Conn: tests push datagrams into in and read what
// the backend wrote from sent.
type fakeConn struct {
	in     chan inPkt
	closed chan struct{}
	once   sync.Once

	mu   sync.Mutex
	sent []sentPkt
}

func newFakeConn() *fakeConn {
	return &fakeConn{in: make(chan inPkt, 1024), closed: make(chan struct{})}
}

func (f *fakeConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case p := <-f.in:
		return copy(b, p.data), p.src, nil
	case <-f.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (f *fakeConn) WriteToUDPAddrPort(b []byte, a netip.AddrPort) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sentPkt{string(b), a})
	return len(b), nil
}

func (f *fakeConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeConn) push(data string, src string) {
	f.in <- inPkt{[]byte(data), netip.MustParseAddrPort(src)}
}

func (f *fakeConn) writes() []sentPkt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sentPkt(nil), f.sent...)
}

// collector records announcements.
type collector struct {
	mu  sync.Mutex
	got []registry.Announcement
}

func (c *collector) emit(a registry.Announcement) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, a)
}

func (c *collector) all() []registry.Announcement {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]registry.Announcement(nil), c.got...)
}

// fakeHTTP serves canned bodies by URL and records requests.
type fakeHTTP struct {
	mu     sync.Mutex
	pages  map[string]string
	status map[string]int
	reqs   []string
	bodies []string
	method []string
}

func (f *fakeHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := r.URL.String()
	f.reqs = append(f.reqs, u)
	f.method = append(f.method, r.Method)
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		f.bodies = append(f.bodies, string(b))
	}
	code := http.StatusOK
	if c, ok := f.status[u]; ok {
		code = c
	}
	body, ok := f.pages[u]
	if !ok {
		code = http.StatusNotFound
	}
	return &http.Response{
		StatusCode: code,
		Status:     fmt.Sprintf("%d", code),
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func (f *fakeHTTP) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reqs...)
}

func newClient(t testing.TB, rt http.RoundTripper) *httpx.Client {
	t.Helper()
	c, err := httpx.New(httpx.Config{Transport: rt, RetryTimeout: -1, MaxRedirects: -1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func runBackend(ctx context.Context, b *Backend, emit func(registry.Announcement)) <-chan error {
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx, emit) }()
	return done
}

type (
	netipAP   = netip.AddrPort
	netipAddr = netip.Addr
)

func mustAP(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

const (
	pubComputerTypes = "wsdp:Device pub:Computer"
	devEPR           = "urn:uuid:11111111-2222-3333-4444-555555555555"
)

func soap(d dialect, id, body string) string {
	return `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="` + nsSOAP12 + `" xmlns:wsa="` + d.addr + `" xmlns:wsd="` + d.discovery + `" xmlns:wsdp="` + nsDevprof + `" xmlns:pub="` + nsPub + `">` +
		`<soap:Header><wsa:To>urn:x</wsa:To><wsa:Action>x</wsa:Action><wsa:MessageID>` + id + `</wsa:MessageID></soap:Header>` +
		`<soap:Body>` + body + `</soap:Body></soap:Envelope>`
}

func target(epr, types, xaddrs string) string {
	return `<wsa:EndpointReference><wsa:Address>` + epr + `</wsa:Address></wsa:EndpointReference>` +
		`<wsd:Types>` + types + `</wsd:Types><wsd:XAddrs>` + xaddrs + `</wsd:XAddrs><wsd:MetadataVersion>1</wsd:MetadataVersion>`
}

func probeMatches(d dialect, id, epr, types, xaddrs string) string {
	return soap(d, id, `<wsd:ProbeMatches><wsd:ProbeMatch>`+target(epr, types, xaddrs)+`</wsd:ProbeMatch></wsd:ProbeMatches>`)
}

func hello(d dialect, id, epr, types, xaddrs string) string {
	return soap(d, id, `<wsd:Hello>`+target(epr, types, xaddrs)+`</wsd:Hello>`)
}

func bye(d dialect, id, epr string) string {
	return soap(d, id, `<wsd:Bye><wsa:EndpointReference><wsa:Address>`+epr+`</wsa:Address></wsa:EndpointReference></wsd:Bye>`)
}

func metadataXML(computer string) string {
	return `<?xml version="1.0"?><soap:Envelope xmlns:soap="` + nsSOAP12 + `" xmlns:wsdp="` + nsDevprof + `" xmlns:pub="` + nsPub + `" xmlns:wsx="http://schemas.xmlsoap.org/ws/2004/09/mex">` +
		`<soap:Body><wsx:Metadata>` +
		`<wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel"><wsdp:ThisModel><wsdp:Manufacturer>Microsoft</wsdp:Manufacturer><wsdp:ModelName>Windows 11</wsdp:ModelName></wsdp:ThisModel></wsx:MetadataSection>` +
		`<wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice"><wsdp:ThisDevice><wsdp:FriendlyName>Desktop</wsdp:FriendlyName></wsdp:ThisDevice></wsx:MetadataSection>` +
		`<wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship"><wsdp:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host"><wsdp:Host><wsdp:Types>pub:Computer</wsdp:Types><pub:Computer>` + computer + `</pub:Computer></wsdp:Host></wsdp:Relationship></wsx:MetadataSection>` +
		`</wsx:Metadata></soap:Body></soap:Envelope>`
}
