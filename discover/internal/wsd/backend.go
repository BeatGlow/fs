package wsd

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/BeatGlow/fs/discover/internal/netx"
	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
)

const smbPort = 445

// Conn is the packet socket the backend uses. [*net.UDPConn] implements it.
type Conn interface {
	ReadFromUDPAddrPort(b []byte) (n int, addr netip.AddrPort, err error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	Close() error
}

// Endpoint is one socket with the interface it belongs to and the
// multicast destinations to probe on it. An endpoint with no Dests only
// listens. An empty Iface is filled in from IfaceOf, when set.
type Endpoint struct {
	Conn    Conn
	Iface   string
	Dests   []netip.AddrPort
	IfaceOf func(netip.Addr) string
}

// Backend is the WS-Discovery backend. It implements [registry.Backend].
type Backend struct {
	o      Options
	client *httpx.Client
}

var _ registry.Backend = (*Backend)(nil)

// New returns a [Backend] for o.
func New(o Options) (*Backend, error) {
	o, err := o.resolved()
	if err != nil {
		return nil, err
	}
	c := o.Client
	if c == nil {
		c, err = httpx.New(httpx.Config{
			Proxy:        func(*http.Request) (*url.URL, error) { return nil, nil },
			MaxRedirects: -1,
			RetryTimeout: -1,
			MaxInFlight:  o.MaxFetches,
			Logger:       o.Log,
		})
		if err != nil {
			return nil, err
		}
	}
	return &Backend{o: o, client: c}, nil
}

// Source implements [registry.Backend].
func (*Backend) Source() registry.Source { return registry.WSD }

type entry struct {
	src     netip.Addr // zone removed
	ann     registry.Announcement
	expires time.Time // zero: never
	xaddrs  []string
	dialect dialect
	epr     string
	hasMeta bool
	retryAt time.Time // when a metadata fetch may be tried again
}

// run is the state of one Run call.
type run struct {
	*Backend
	ctx     context.Context
	emitFn  func(registry.Announcement)
	lim     *netx.Limiter
	sem     chan struct{}
	wg      sync.WaitGroup
	emitMu  sync.Mutex
	mu      sync.Mutex
	known   map[string]*entry // by endpoint address
	pending map[string]struct{}
	resolve map[string]resolving // Resolves sent, by endpoint address
	eps     []Endpoint
	ids     idSet
}

// resolving is a Resolve sent to src, awaiting a ResolveMatches.
type resolving struct {
	src netip.Addr // zone removed
	at  time.Time
}

// resolveRetry is how long a sent Resolve is awaited before another may go.
const resolveRetry = 5 * time.Second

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
		lim:     netx.NewLimiter(b.o.PacketsPerSecond, netx.DefaultMaxSources),
		sem:     make(chan struct{}, b.o.MaxFetches),
		known:   make(map[string]*entry),
		pending: make(map[string]struct{}),
		resolve: make(map[string]resolving),
		eps:     eps,
		ids:     newIDSet(2048),
	}
	stop := context.AfterFunc(ctx, func() {
		for _, ep := range eps {
			_ = ep.Conn.Close()
		}
	})
	for _, ep := range eps {
		r.wg.Go(func() { r.readLoop(ep) })
	}
	r.wg.Go(func() { r.probeLoop(eps) })
	r.wg.Go(r.sweepLoop)
	<-ctx.Done()
	stop()
	for _, ep := range eps {
		_ = ep.Conn.Close()
	}
	r.wg.Wait()
	return nil
}

func (r *run) emit(a registry.Announcement) {
	r.emitMu.Lock()
	defer r.emitMu.Unlock()
	if r.ctx.Err() == nil {
		r.emitFn(a)
	}
}

func (r *run) readLoop(ep Endpoint) {
	buf := make([]byte, r.o.MaxPacket+1)
	for {
		n, src, err := ep.Conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			r.o.Log.Debug(r.ctx, "wsd read failed", slog.Any(logx.KeyErr, err))
			if !r.sleep(time.Second) {
				return
			}
			continue
		}
		if n > r.o.MaxPacket {
			continue
		}
		iface := ep.Iface
		if iface == "" && ep.IfaceOf != nil {
			iface = ep.IfaceOf(src.Addr())
		}
		r.handle(buf[:n], src, iface, ep)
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

// probeLoop sends three rounds of probes (UDP is lossy) per search
// interval, with jitter between them.
func (r *run) probeLoop(eps []Endpoint) {
	dialects := []dialect{dialect11}
	if !r.o.NoLegacy {
		dialects = append(dialects, dialect05)
	}
	for {
		for i := range 3 {
			if i > 0 && !r.sleep(100*time.Millisecond+rand.N(100*time.Millisecond)) { //nolint:gosec // jitter only
				return
			}
			for _, ep := range eps {
				for _, dest := range ep.Dests {
					for _, d := range dialects {
						for _, types := range r.o.Types {
							pkt := probeMessage(d, types, newMessageID())
							if _, err := ep.Conn.WriteToUDPAddrPort(pkt, dest); err != nil && r.ctx.Err() == nil {
								r.o.Log.Debug(r.ctx, "wsd probe failed", slog.Any(logx.KeyErr, err))
							}
						}
					}
				}
			}
		}
		if r.o.SearchInterval < 0 || !r.sleep(r.o.SearchInterval) {
			return
		}
	}
}

// sweepEvery is how often expired entries are collected.
const sweepEvery = 5 * time.Second

func (r *run) sweepLoop() {
	for r.sleep(sweepEvery) {
		now := r.o.Now()
		var gone []registry.Announcement
		r.mu.Lock()
		for k, e := range r.known {
			if !e.expires.IsZero() && !e.expires.After(now) {
				delete(r.known, k)
				gone = append(gone, goneOf(e.ann))
			}
		}
		for k, p := range r.resolve {
			if now.Sub(p.at) >= resolveRetry {
				delete(r.resolve, k)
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

func (r *run) expiry(now time.Time) time.Time {
	if r.o.TTL < 0 {
		return time.Time{}
	}
	return now.Add(r.o.TTL)
}

func (r *run) handle(pkt []byte, src netip.AddrPort, iface string, ep Endpoint) {
	ip := src.Addr()
	if !ip.IsValid() || ip.IsMulticast() || ip.IsUnspecified() || src.Port() == 0 {
		return
	}
	if !r.lim.Allow(ip, r.o.Now()) {
		return
	}
	m, err := parseMessage(pkt)
	if errors.Is(err, errQuery) {
		return
	}
	if err != nil {
		r.o.Log.Debug(r.ctx, "wsd bad packet", slog.Any(logx.KeyErr, err))
		return
	}
	// SOAP-over-UDP repeats messages; act on each message ID once.
	if m.id != "" && !r.ids.add(m.id) {
		return
	}
	for _, mt := range m.matches {
		if mt.epr == "" {
			continue
		}
		switch m.kind {
		case kindBye:
			r.bye(mt, ip)
		case kindHello, kindProbeMatches:
			if !mt.isComputer() {
				continue
			}
			// Announce now (the address names the host until metadata
			// arrives) and ask for the XAddrs the match left out.
			r.seen(m.dialect, mt, src, iface)
			if len(mt.xaddrs) == 0 && !r.hasMeta(mt.epr, ip) {
				r.sendResolve(m.dialect, mt.epr, src, iface, ep)
			}
		case kindResolveMatches:
			if r.takeResolve(mt.epr, ip) {
				r.seen(m.dialect, mt, src, iface)
			}
		}
	}
}

// hasMeta reports whether epr is announced by the host at ip with its
// metadata already read.
func (r *run) hasMeta(epr string, ip netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.known[epr]
	return e != nil && e.src == ip.WithZone("") && e.hasMeta
}

// sendResolve asks for the XAddrs the match from src left out. Like the
// Probe it goes to the multicast group (the host replies from a port it
// does not listen on, so a unicast Resolve would be lost), on a search
// socket, to which the unicast reply comes back.
func (r *run) sendResolve(d dialect, epr string, src netip.AddrPort, iface string, ep Endpoint) {
	if len(ep.Dests) == 0 {
		ep = Endpoint{}
		for _, c := range r.eps {
			if len(c.Dests) > 0 && c.Dests[0].Addr().Is4() == src.Addr().Is4() && (iface == "" || c.Iface == "" || c.Iface == iface) {
				ep = c
				break
			}
		}
		if ep.Conn == nil {
			return
		}
	}
	ip := src.Addr().WithZone("")
	now := r.o.Now()
	r.mu.Lock()
	if p, ok := r.resolve[epr]; ok && p.src == ip && now.Sub(p.at) < resolveRetry {
		r.mu.Unlock()
		return
	}
	r.resolve[epr] = resolving{src: ip, at: now}
	r.mu.Unlock()
	pkt := resolveMessage(d, epr, newMessageID())
	for _, dest := range ep.Dests {
		if _, err := ep.Conn.WriteToUDPAddrPort(pkt, dest); err != nil && r.ctx.Err() == nil {
			r.o.Log.Debug(r.ctx, "wsd resolve failed", slog.Any(logx.KeyErr, err))
		}
	}
}

// takeResolve reports whether a Resolve for epr is outstanding to ip, and
// clears it.
func (r *run) takeResolve(epr string, ip netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.resolve[epr]
	if !ok || p.src != ip.WithZone("") {
		return false
	}
	delete(r.resolve, epr)
	return true
}

func (r *run) bye(mt match, ip netip.Addr) {
	r.mu.Lock()
	e := r.known[mt.epr]
	// Only the host that announced a service may retract it.
	if e == nil || e.src != ip.WithZone("") {
		r.mu.Unlock()
		return
	}
	delete(r.known, mt.epr)
	r.mu.Unlock()
	r.emit(goneOf(e.ann))
}

func (r *run) seen(d dialect, mt match, src netip.AddrPort, iface string) {
	now := r.o.Now()
	expires := r.expiry(now)
	ip := src.Addr().WithZone("")
	r.mu.Lock()
	if e := r.known[mt.epr]; e != nil && e.src == ip {
		if len(e.xaddrs) == 0 && len(mt.xaddrs) > 0 {
			// Learned from a ResolveMatches: fetch the metadata now.
			e.xaddrs, e.retryAt = mt.xaddrs, time.Time{}
		}
		e.expires = expires
		a := e.ann
		a.Expires = expires
		retry := !e.hasMeta && !now.Before(e.retryAt) && len(e.xaddrs) > 0
		if retry {
			e.retryAt = now.Add(r.o.FailTTL)
			r.pending[mt.epr] = struct{}{}
		}
		r.mu.Unlock()
		r.emit(a)
		if retry {
			r.wg.Go(func() { r.complete(mt, d, src, iface) })
		}
		return
	}
	_, busy := r.pending[mt.epr]
	if busy || len(r.known)+len(r.pending) >= r.o.MaxHosts {
		r.mu.Unlock()
		return
	}
	r.pending[mt.epr] = struct{}{}
	r.mu.Unlock()
	r.wg.Go(func() { r.complete(mt, d, src, iface) })
}

// complete fetches the metadata, if the XAddrs allow it, and announces the
// computer.
func (r *run) complete(mt match, d dialect, src netip.AddrPort, iface string) {
	var md metadata
	var err error
	if x, ok := pickXAddr(mt.xaddrs, src.Addr()); ok {
		select {
		case r.sem <- struct{}{}:
			md, err = r.fetchMetadata(r.ctx, getURL(src.Addr(), x), d, mt.epr)
			<-r.sem
		case <-r.ctx.Done():
			err = r.ctx.Err()
		}
	} else {
		err = errors.New("wsd: no XAddrs entry on the announcing host")
	}
	if r.ctx.Err() != nil {
		return
	}
	host, domain := parseComputer(md.computer)
	hasMeta := err == nil && host != ""
	if err != nil {
		r.o.Log.Debug(r.ctx, "wsd metadata failed", slog.String(logx.KeyHost, src.Addr().String()), slog.Any(logx.KeyErr, err))
	}
	now := r.o.Now()
	expires := r.expiry(now)
	name := host
	if name == "" {
		name = src.Addr().WithZone("").String()
	}
	a := registry.Announcement{
		Source:  registry.WSD,
		Kind:    "smb",
		ID:      mt.epr,
		Name:    name,
		Host:    host,
		Addrs:   []netip.AddrPort{netip.AddrPortFrom(src.Addr(), smbPort)},
		Domain:  domain,
		Model:   md.modelName,
		Iface:   iface,
		Expires: expires,
	}
	if md.manufacturer != "" {
		a.Attrs = map[string]string{"manufacturer": md.manufacturer}
	}
	r.mu.Lock()
	delete(r.pending, mt.epr)
	r.known[mt.epr] = &entry{
		src: src.Addr().WithZone(""), ann: a, expires: expires, xaddrs: mt.xaddrs, dialect: d,
		epr: mt.epr, hasMeta: hasMeta, retryAt: now.Add(r.o.FailTTL),
	}
	r.mu.Unlock()
	r.emit(a)
}

// idSet remembers the most recent message IDs, to drop repeats.
type idSet struct {
	mu    *sync.Mutex
	max   int
	seen  map[string]struct{}
	order *list.List
}

func newIDSet(limit int) idSet {
	return idSet{mu: new(sync.Mutex), max: limit, seen: make(map[string]struct{}), order: list.New()}
}

// add records id and reports whether it was new.
func (s idSet) add(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[id]; ok {
		return false
	}
	if s.order.Len() >= s.max {
		old := s.order.Front()
		delete(s.seen, old.Value.(string))
		s.order.Remove(old)
	}
	s.seen[id] = struct{}{}
	s.order.PushBack(id)
	return true
}

func errAttr(err error) slog.Attr { return slog.Any(logx.KeyErr, err) }
