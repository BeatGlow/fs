package ssdp

import (
	"bytes"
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
}

func (f *fakeHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := r.URL.String()
	f.reqs = append(f.reqs, u)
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

func descXML(udn, name string, contentDirectory bool) string {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major></specVersion><device>`)
	b.WriteString("<deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType>")
	b.WriteString("<friendlyName>" + name + "</friendlyName><manufacturer>Acme</manufacturer><modelName>Box 1</modelName>")
	b.WriteString("<UDN>" + udn + "</UDN><serviceList>")
	if contentDirectory {
		b.WriteString("<service><serviceType>urn:schemas-upnp-org:service:ContentDirectory:1</serviceType></service>")
	}
	b.WriteString("<service><serviceType>urn:schemas-upnp-org:service:ConnectionManager:1</serviceType></service>")
	b.WriteString("</serviceList></device></root>")
	return b.String()
}

const mediaServer1 = "urn:schemas-upnp-org:device:MediaServer:1"

func response(st, usn, loc string, maxAge int) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=%d\r\nEXT:\r\nLOCATION: %s\r\nST: %s\r\nUSN: %s\r\n\r\n", maxAge, loc, st, usn)
}

func notify(nts, nt, usn, loc string, maxAge int) string {
	return fmt.Sprintf("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=%d\r\nLOCATION: %s\r\nNT: %s\r\nNTS: %s\r\nUSN: %s\r\n\r\n", maxAge, loc, nt, nts, usn)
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
