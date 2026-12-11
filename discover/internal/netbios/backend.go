package netbios

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/BeatGlow/fs/discover/internal/netx"
	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/logx"
)

const smbPort = 445

// followUpWait is how long a broadcast ID or a unicast follow-up stays
// valid.
const followUpWait = 10 * time.Second

// Conn is the packet socket the backend uses. [*net.UDPConn] implements it.
type Conn interface {
	ReadFromUDPAddrPort(b []byte) (n int, addr netip.AddrPort, err error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	Close() error
}

// Endpoint is one socket on one interface. Dests are the broadcast
// addresses to ask, with port 137. Subnet is the interface's network, used
// to choose the socket for a configured host.
type Endpoint struct {
	Conn   Conn
	Iface  string
	Dests  []netip.AddrPort
	Subnet netip.Prefix
}

// Backend is the NetBIOS backend. It implements [registry.Backend].
type Backend struct {
	o Options
}

var _ registry.Backend = (*Backend)(nil)

// New returns a [Backend] for o.
func New(o Options) (*Backend, error) {
	o, err := o.resolved()
	if err != nil {
		return nil, err
	}
	return &Backend{o: o}, nil
}

// Source implements [registry.Backend].
func (*Backend) Source() registry.Source { return registry.NetBIOS }

type entry struct {
	ep      int
	ann     registry.Announcement
	expires time.Time // zero: never
}

type followUp struct {
	ip netip.Addr
	ep int
	at time.Time
}

// run is the state of one Run call.
type run struct {
	*Backend
	ctx    context.Context
	emitFn func(registry.Announcement)
	eps    []Endpoint
	lim    *netx.Limiter
	wg     sync.WaitGroup
	emitMu sync.Mutex

	mu      sync.Mutex
	known   map[netip.Addr]*entry
	bcast   map[uint16]time.Time // IDs of broadcast rounds
	pending map[uint16]followUp  // IDs of unicast questions
	asked   map[netip.Addr]struct{}
}

// Run implements [registry.Backend].
func (b *Backend) Run(ctx context.Context, emit func(registry.Announcement)) error {
	open := b.o.Endpoints
	if open == nil {
		open = b.systemEndpoints
	}
	eps, err := open(ctx)
	if err != nil {
		return err
	}
	if len(eps) == 0 {
		return errNoEndpoints
	}
	r := &run{
		Backend: b,
		ctx:     ctx,
		emitFn:  emit,
		eps:     eps,
		lim:     netx.NewLimiter(b.o.PacketsPerSecond, netx.DefaultMaxSources),
		known:   make(map[netip.Addr]*entry),
		bcast:   make(map[uint16]time.Time),
		pending: make(map[uint16]followUp),
		asked:   make(map[netip.Addr]struct{}),
	}
	stop := context.AfterFunc(ctx, r.closeAll)
	for i := range eps {
		r.wg.Go(func() { r.readLoop(i) })
	}
	r.wg.Go(r.searchLoop)
	r.wg.Go(r.sweepLoop)
	<-ctx.Done()
	stop()
	r.closeAll()
	r.wg.Wait()
	return nil
}

func (r *run) closeAll() {
	for _, ep := range r.eps {
		_ = ep.Conn.Close()
	}
}

func (r *run) emit(a registry.Announcement) {
	r.emitMu.Lock()
	defer r.emitMu.Unlock()
	if r.ctx.Err() == nil {
		r.emitFn(a)
	}
}

func (r *run) readLoop(i int) {
	ep := r.eps[i]
	buf := make([]byte, r.o.MaxPacket+1)
	for {
		n, src, err := ep.Conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			r.o.Log.Debug(r.ctx, "netbios read failed", slog.Any(logx.KeyErr, err))
			if !r.sleep(time.Second) {
				return
			}
			continue
		}
		if n > r.o.MaxPacket {
			continue
		}
		r.handle(i, buf[:n], src)
	}
}

func (r *run) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-r.ctx.Done():
		return false
	}
}

// newID returns a random transaction ID not in use. r.mu must be held.
func (r *run) newID() uint16 {
	for range 16 {
		var b [2]byte
		_, _ = crand.Read(b[:]) // never fails (Go 1.24+)
		id := binary.BigEndian.Uint16(b[:])
		_, a := r.bcast[id]
		_, p := r.pending[id]
		if !a && !p {
			return id
		}
	}
	return 0
}

func (r *run) send(i int, pkt []byte, dest netip.AddrPort) {
	if _, err := r.eps[i].Conn.WriteToUDPAddrPort(pkt, dest); err != nil && r.ctx.Err() == nil {
		r.o.Log.Debug(r.ctx, "netbios send failed", slog.Any(logx.KeyErr, err))
	}
}

// ask sends a unicast NODE STATUS question to ip through endpoint i and
// remembers its ID. It reports whether a question was sent.
func (r *run) ask(i int, ip netip.Addr) bool {
	r.mu.Lock()
	if _, busy := r.asked[ip]; busy || len(r.pending) >= r.o.MaxHosts {
		r.mu.Unlock()
		return false
	}
	id := r.newID()
	r.pending[id] = followUp{ip: ip, ep: i, at: r.o.Now()}
	r.asked[ip] = struct{}{}
	r.mu.Unlock()
	r.send(i, nodeStatusRequest(id, false), netip.AddrPortFrom(ip, nbnsPort))
	return true
}

// searchLoop runs one round per interval: broadcast three times (UDP is
// lossy) with jitter, and ask known and configured hosts by unicast.
func (r *run) searchLoop() {
	for {
		r.mu.Lock()
		id := r.newID()
		r.bcast[id] = r.o.Now()
		known := make([]netip.Addr, 0, len(r.known))
		eps := make([]int, 0, len(r.known))
		for ip, e := range r.known {
			known = append(known, ip)
			eps = append(eps, e.ep)
		}
		r.mu.Unlock()
		for n := range 3 {
			if n > 0 && !r.sleep(100*time.Millisecond+rand.N(100*time.Millisecond)) { //nolint:gosec // jitter only
				return
			}
			for i, ep := range r.eps {
				for _, dest := range ep.Dests {
					r.send(i, nodeStatusRequest(id, true), dest)
				}
			}
		}
		for n, ip := range known {
			r.ask(eps[n], ip)
		}
		for _, ip := range r.o.Hosts {
			r.ask(r.endpointFor(ip), ip)
		}
		if r.o.SearchInterval < 0 || !r.sleep(r.o.SearchInterval) {
			return
		}
	}
}

// endpointFor picks the endpoint whose subnet holds ip, or the first.
func (r *run) endpointFor(ip netip.Addr) int {
	for i, ep := range r.eps {
		if ep.Subnet.IsValid() && ep.Subnet.Contains(ip) {
			return i
		}
	}
	return 0
}

// sweepEvery is how often expired entries and stale IDs are collected.
const sweepEvery = 5 * time.Second

func (r *run) sweepLoop() {
	for r.sleep(sweepEvery) {
		now := r.o.Now()
		var gone []registry.Announcement
		r.mu.Lock()
		for ip, e := range r.known {
			if !e.expires.IsZero() && !e.expires.After(now) {
				delete(r.known, ip)
				gone = append(gone, goneOf(e.ann))
			}
		}
		for id, t := range r.bcast {
			if now.Sub(t) > followUpWait {
				delete(r.bcast, id)
			}
		}
		for id, f := range r.pending {
			if now.Sub(f.at) > followUpWait {
				delete(r.pending, id)
				delete(r.asked, f.ip)
			}
		}
		r.mu.Unlock()
		for _, a := range gone {
			r.emit(a)
		}
	}
}

func goneOf(a registry.Announcement) registry.Announcement {
	return registry.Announcement{Source: a.Source, Kind: a.Kind, ID: a.ID, Name: a.Name, Iface: a.Iface, Gone: true}
}

func (r *run) handle(i int, pkt []byte, src netip.AddrPort) {
	ip := src.Addr().Unmap()
	if !ip.Is4() || ip.IsMulticast() || ip.IsUnspecified() || src.Port() == 0 {
		return
	}
	if !r.lim.Allow(ip, r.o.Now()) {
		return
	}
	st, err := parseNodeStatus(pkt)
	if err != nil {
		r.o.Log.Debug(r.ctx, "netbios bad packet", slog.Any(logx.KeyErr, err))
		return
	}
	r.mu.Lock()
	_, isBcast := r.bcast[st.id]
	_, knownHost := r.known[ip]
	f, isFollow := r.pending[st.id]
	r.mu.Unlock()
	switch {
	case isFollow && f.ip == ip:
		r.mu.Lock()
		delete(r.pending, st.id)
		delete(r.asked, ip)
		r.mu.Unlock()
		r.announce(f.ep, ip, st)
	case isBcast && !knownHost:
		// A broadcast answer is only a lead. The report is taken from the
		// unicast answer, which only the real host at ip receives.
		r.ask(i, ip)
	}
}

func (r *run) announce(i int, ip netip.Addr, st status) {
	s := st.summarize()
	if s.server == "" {
		return
	}
	now := r.o.Now()
	var expires time.Time
	if r.o.TTL > 0 {
		expires = now.Add(r.o.TTL)
	}
	a := registry.Announcement{
		Source:  registry.NetBIOS,
		Kind:    "smb",
		ID:      s.server + "@" + ip.String(),
		Name:    s.server,
		Addrs:   []netip.AddrPort{netip.AddrPortFrom(ip, smbPort)},
		Iface:   r.eps[i].Iface,
		Expires: expires,
	}
	if isHostName(s.server) && !strings.Contains(s.server, ".") {
		a.Host = s.server
	}
	if isHostName(s.group) {
		a.Domain = s.group
	}
	r.mu.Lock()
	old := r.known[ip]
	if old == nil && len(r.known) >= r.o.MaxHosts {
		r.mu.Unlock()
		return
	}
	r.known[ip] = &entry{ep: i, ann: a, expires: expires}
	r.mu.Unlock()
	if old != nil && old.ann.ID != a.ID {
		r.emit(goneOf(old.ann)) // the host changed its name
	}
	r.emit(a)
}
