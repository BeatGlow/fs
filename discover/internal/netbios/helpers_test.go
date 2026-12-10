package netbios

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/beatglow/fs/discover/internal/registry"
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

func runBackend(ctx context.Context, b *Backend, emit func(registry.Announcement)) <-chan error {
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx, emit) }()
	return done
}

type (
	netipAP = netip.AddrPort
)

func mustAP(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// nameTable is a NODE STATUS response for the given names.
type nbName struct {
	name   string
	suffix byte
	flags  uint16
}

const (
	fActive = 0x0400
	fGroup  = 0x8000
)

func rrName() []byte {
	b := []byte{32, 'C', 'K'}
	for range 15 {
		b = append(b, 'A', 'A')
	}
	return append(b, 0)
}

func statusResponse(id uint16, names ...nbName) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0)
	b = append(b, rrName()...)
	b = append(b, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0)
	rd := []byte{byte(len(names))} //nolint:gosec // test data is small
	for _, n := range names {
		var e [nameEntryLen]byte
		copy(e[:15], strings.Repeat(" ", 15))
		copy(e[:15], n.name)
		e[15] = n.suffix
		binary.BigEndian.PutUint16(e[16:], n.flags)
		rd = append(rd, e[:]...)
	}
	rd = append(rd, make([]byte, 46)...)                  // statistics
	b = binary.BigEndian.AppendUint16(b, uint16(len(rd))) //nolint:gosec // test data is small
	return append(b, rd...)
}

// windowsHost is the name table of a typical Windows computer.
func windowsHost(name, workgroup string) []nbName {
	return []nbName{
		{name, 0x00, fActive},
		{workgroup, 0x00, fActive | fGroup},
		{name, 0x20, fActive},
		{workgroup, 0x1e, fActive | fGroup},
	}
}

// idOf returns the transaction ID of a request packet.
func idOf(p string) uint16 { return uint16(p[0])<<8 | uint16(p[1]) }
