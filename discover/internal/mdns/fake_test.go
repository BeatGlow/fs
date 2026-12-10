package mdns

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/beatglow/fs/discover/internal/registry"
)

// fakeLink is an in-process Link. Tests push datagrams with deliver and read
// what the backend sent from sent.
type fakeLink struct {
	listen bool
	in     chan Packet
	sent   chan sentPacket
	closed chan struct{}
	once   sync.Once
}

type sentPacket struct {
	data []byte
	dst  netip.AddrPort
	at   time.Time
}

func newFakeLink(listen bool) *fakeLink {
	return &fakeLink{
		listen: listen,
		in:     make(chan Packet, 64),
		sent:   make(chan sentPacket, 1024),
		closed: make(chan struct{}),
	}
}

func (l *fakeLink) Recv(buf []byte) (Packet, error) {
	select {
	case p := <-l.in:
		n := copy(buf, p.Data)
		p.Truncated = n < len(p.Data)
		p.Data = buf[:n]
		return p, nil
	case <-l.closed:
		return Packet{}, net.ErrClosed
	}
}

func (l *fakeLink) Send(b []byte, dst netip.AddrPort) error {
	select {
	case l.sent <- sentPacket{data: append([]byte(nil), b...), dst: dst, at: time.Now()}:
	default:
	}
	return nil
}

func (l *fakeLink) Listening() bool { return l.listen }

func (l *fakeLink) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *fakeLink) isClosed() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

// deliver queues a datagram from src with IP TTL 255.
func (l *fakeLink) deliver(data []byte, src string) {
	l.deliverTTL(data, src, 255)
}

func (l *fakeLink) deliverTTL(data []byte, src string, ttl int) {
	l.in <- Packet{Data: data, Src: netip.MustParseAddrPort(src), TTL: ttl}
}

// drain returns the packets sent so far.
func (l *fakeLink) drain() []sentPacket {
	var out []sentPacket
	for {
		select {
		case p := <-l.sent:
			out = append(out, p)
		default:
			return out
		}
	}
}

// questions decodes the questions of every sent packet.
func questionsOf(t *testing.T, pkts []sentPacket) []question {
	t.Helper()
	var out []question
	for _, p := range pkts {
		var parser dnsmessage.Parser
		if _, err := parser.Start(p.data); err != nil {
			t.Fatalf("sent packet does not parse: %v", err)
		}
		qs, err := parser.AllQuestions()
		if err != nil {
			t.Fatalf("sent questions do not parse: %v", err)
		}
		for _, q := range qs {
			out = append(out, question{q.Name.String(), q.Type})
		}
	}
	return out
}

// fakeNet is a Network with fixed interfaces and fake links.
type fakeNet struct {
	mu      sync.Mutex
	ifaces  []Interface
	links   map[linkKey]*fakeLink
	failing map[linkKey]error
	opens   int
}

func newFakeNet(ifaces ...Interface) *fakeNet {
	return &fakeNet{ifaces: ifaces, links: map[linkKey]*fakeLink{}, failing: map[linkKey]error{}}
}

func (n *fakeNet) Interfaces() ([]Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]Interface(nil), n.ifaces...), nil
}

func (n *fakeNet) Open(ifc Interface, v6, listen bool) (Link, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	k := linkKey{ifc.Name, v6, listen}
	n.opens++
	if err := n.failing[k]; err != nil {
		return nil, err
	}
	l := newFakeLink(listen)
	n.links[k] = l
	return l, nil
}

func (n *fakeNet) link(name string, v6, listen bool) *fakeLink {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.links[linkKey{name, v6, listen}]
}

func (n *fakeNet) setIfaces(ifaces ...Interface) {
	n.mu.Lock()
	n.ifaces = ifaces
	n.mu.Unlock()
}

type brokenNet struct{}

func (brokenNet) Interfaces() ([]Interface, error)         { return nil, errors.New("no netlink") }
func (brokenNet) Open(Interface, bool, bool) (Link, error) { return nil, errors.New("unreachable") }

var en0 = Interface{
	Name:     "en0",
	Index:    2,
	Flags:    net.FlagUp | net.FlagMulticast,
	Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.10/24"), netip.MustParsePrefix("fe80::1/64")},
}

// collector gathers announcements emitted by a backend.
type collector struct {
	mu  sync.Mutex
	got []registry.Announcement
}

func (c *collector) emit(a registry.Announcement) {
	c.mu.Lock()
	c.got = append(c.got, a)
	c.mu.Unlock()
}

func (c *collector) all() []registry.Announcement {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]registry.Announcement(nil), c.got...)
}

func (c *collector) last() (registry.Announcement, bool) {
	all := c.all()
	if len(all) == 0 {
		return registry.Announcement{}, false
	}
	return all[len(all)-1], true
}

// spec describes one record of a fake response.
type spec struct {
	name  string
	typ   dnsmessage.Type
	ttl   uint32
	flush bool
	ptr   string
	host  string // SRV target
	port  uint16
	prio  uint16
	wt    uint16
	txt   []string
	addr  string
}

func mustName(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func (s spec) add(b *dnsmessage.Builder) error {
	class := dnsmessage.ClassINET
	if s.flush {
		class |= 0x8000
	}
	h := dnsmessage.ResourceHeader{Name: mustName(s.name), Type: s.typ, Class: class, TTL: s.ttl}
	switch s.typ {
	case dnsmessage.TypePTR:
		return b.PTRResource(h, dnsmessage.PTRResource{PTR: mustName(s.ptr)})
	case dnsmessage.TypeSRV:
		return b.SRVResource(h, dnsmessage.SRVResource{Priority: s.prio, Weight: s.wt, Port: s.port, Target: mustName(s.host)})
	case dnsmessage.TypeTXT:
		return b.TXTResource(h, dnsmessage.TXTResource{TXT: s.txt})
	case dnsmessage.TypeA:
		var a dnsmessage.AResource
		a.A = netip.MustParseAddr(s.addr).As4()
		return b.AResource(h, a)
	default:
		var a dnsmessage.AAAAResource
		a.AAAA = netip.MustParseAddr(s.addr).As16()
		return b.AAAAResource(h, a)
	}
}

// response builds a response message with answers and additionals.
func response(tb testing.TB, answers, additionals []spec) []byte {
	tb.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, Authoritative: true})
	must := func(err error) {
		if err != nil {
			tb.Fatal(err)
		}
	}
	must(b.StartQuestions())
	must(b.StartAnswers())
	for _, s := range answers {
		must(s.add(&b))
	}
	must(b.StartAuthorities())
	must(b.StartAdditionals())
	for _, s := range additionals {
		must(s.add(&b))
	}
	msg, err := b.Finish()
	must(err)
	return msg
}

func ptr(typ, inst string, ttl uint32) spec {
	return spec{name: typ, typ: dnsmessage.TypePTR, ttl: ttl, ptr: inst}
}

func srv(inst, host string, port uint16, ttl uint32) spec {
	return spec{name: inst, typ: dnsmessage.TypeSRV, ttl: ttl, host: host, port: port}
}

func txt(inst string, ttl uint32, kv ...string) spec {
	return spec{name: inst, typ: dnsmessage.TypeTXT, ttl: ttl, txt: kv}
}

func a4(host, addr string, ttl uint32) spec {
	return spec{name: host, typ: dnsmessage.TypeA, ttl: ttl, addr: addr}
}

func a6(host, addr string, ttl uint32) spec {
	return spec{name: host, typ: dnsmessage.TypeAAAA, ttl: ttl, addr: addr}
}

// nfsReply is a full DNS-SD answer for one NFS export.
func nfsReply(tb testing.TB, ttl uint32) []byte {
	const inst = "Music._nfs._tcp.local."
	return response(tb,
		[]spec{ptr("_nfs._tcp.local.", inst, ttl)},
		[]spec{
			srv(inst, "nas.local.", 2049, ttl),
			txt(inst, ttl, "path=/export/music"),
			a4("nas.local.", "192.168.1.20", ttl),
			a6("nas.local.", "fe80::20", ttl),
		})
}
