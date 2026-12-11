package ssdp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BeatGlow/fs/discover/internal/netx"
	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
)

// Conn is the packet socket the backend uses. [*net.UDPConn] implements it.
type Conn interface {
	ReadFromUDPAddrPort(b []byte) (n int, addr netip.AddrPort, err error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	Close() error
}

// Endpoint is one socket with the interface it belongs to and the
// multicast destinations to search on it. An endpoint with no Dests only
// listens. An empty Iface is filled in from IfaceOf, when set.
type Endpoint struct {
	Conn  Conn
	Iface string
	Dests []netip.AddrPort

	// IfaceOf names the interface a source address belongs to, for a
	// socket that serves several interfaces. Optional.
	IfaceOf func(netip.Addr) string
}

// Backend is the SSDP discovery backend. It implements [registry.Backend].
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
func (*Backend) Source() registry.Source { return registry.SSDP }

type entry struct {
	src      netip.Addr // zone removed
	location string
	ann      registry.Announcement
	expires  time.Time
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
	known   map[string]*entry    // by lower-case UDN
	pending map[string]struct{}  // fetches in flight, by UDN
	failed  map[string]time.Time // source and location hash -> retry-not-before; at most MaxDevices
	failedN map[string]int       // source -> entries of failed; at most maxFailedPerSource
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
		lim:     netx.NewLimiter(b.o.PacketsPerSecond, netx.DefaultMaxSources),
		sem:     make(chan struct{}, b.o.MaxFetches),
		known:   make(map[string]*entry),
		pending: make(map[string]struct{}),
		failed:  make(map[string]time.Time),
		failedN: make(map[string]int),
	}
	stop := context.AfterFunc(ctx, func() {
		for _, ep := range eps {
			_ = ep.Conn.Close()
		}
	})
	for _, ep := range eps {
		r.wg.Go(func() { r.readLoop(ep) })
	}
	r.wg.Go(func() { r.searchLoop(eps) })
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
			r.o.Log.Debug(r.ctx, "ssdp read failed", slog.Any(logx.KeyErr, err))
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
		r.handle(buf[:n], src, iface)
	}
}

// sleep waits d or until the run ends, and reports whether it should go on.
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

// searchLoop sends three rounds of searches (UDP is lossy) per search
// interval, with jitter between them.
func (r *run) searchLoop(eps []Endpoint) {
	for {
		for i := range 3 {
			if i > 0 && !r.sleep(100*time.Millisecond+rand.N(100*time.Millisecond)) { //nolint:gosec // jitter only
				return
			}
			for _, ep := range eps {
				for _, dest := range ep.Dests {
					for _, st := range r.o.Targets {
						_, err := ep.Conn.WriteToUDPAddrPort(searchRequest(dest, st, r.o.MX), dest)
						if err != nil && r.ctx.Err() == nil {
							r.o.Log.Debug(r.ctx, "ssdp search failed", slog.Any(logx.KeyErr, err))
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
			if !e.expires.After(now) {
				delete(r.known, k)
				gone = append(gone, goneOf(e.ann))
			}
		}
		r.sweepFailed(now)
		r.mu.Unlock()
		for _, a := range gone {
			r.emit(a)
		}
	}
}

func goneOf(a registry.Announcement) registry.Announcement {
	return registry.Announcement{Source: a.Source, Kind: a.Kind, ID: a.ID, Name: a.Name, Iface: a.Iface, Gone: true}
}

func (r *run) wanted(t string) bool {
	for _, w := range r.o.Targets {
		if strings.EqualFold(w, t) {
			return true
		}
	}
	return false
}

func (r *run) handle(pkt []byte, src netip.AddrPort, iface string) {
	ip := src.Addr()
	if !ip.IsValid() || ip.IsMulticast() || ip.IsUnspecified() || src.Port() == 0 {
		return
	}
	if !r.lim.Allow(ip, r.o.Now()) {
		return
	}
	m, err := parseMessage(pkt)
	if err != nil {
		r.o.Log.Debug(r.ctx, "ssdp bad packet", slog.Any(logx.KeyErr, err))
		return
	}
	switch m.kind {
	case kindResponse:
		if r.wanted(m.st) {
			r.alive(m, src, iface)
		}
	case kindNotify:
		if !r.wanted(m.nt) {
			return
		}
		switch strings.ToLower(m.nts) {
		case "ssdp:alive":
			r.alive(m, src, iface)
		case "ssdp:byebye":
			r.byebye(m, ip)
		}
	}
}

func (r *run) byebye(m message, ip netip.Addr) {
	udn, ok := udnFromUSN(m.usn)
	if !ok {
		return
	}
	key := strings.ToLower(udn)
	r.mu.Lock()
	e := r.known[key]
	// Only the host that announced a device may retract it.
	if e == nil || e.src != ip.WithZone("") {
		r.mu.Unlock()
		return
	}
	delete(r.known, key)
	r.mu.Unlock()
	r.emit(goneOf(e.ann))
}

// sweepFailed forgets failures whose time has passed. r.mu must be held.
func (r *run) sweepFailed(now time.Time) {
	for k, t := range r.failed {
		if !t.After(now) {
			r.forgetFailed(k)
		}
	}
}

// maxFailedPerSource bounds the failure memory one source address may take,
// so a host that sends many distinct locations cannot crowd out the failures
// of every other host and keep their devices from being fetched.
const maxFailedPerSource = 8

// failSource returns the source address part of a failure key.
func failSource(failKey string) string {
	src, _, _ := strings.Cut(failKey, " ")
	return src
}

// rememberFailed records a failed fetch until until. It reports false, and
// records nothing, if the memory or the source's share of it is full. r.mu
// must be held.
func (r *run) rememberFailed(failKey string, until time.Time) bool {
	if _, seen := r.failed[failKey]; !seen {
		src := failSource(failKey)
		if len(r.failed) >= r.o.MaxDevices || r.failedN[src] >= maxFailedPerSource {
			return false
		}
		r.failedN[src]++
	}
	r.failed[failKey] = until
	return true
}

// forgetFailed drops a failure. r.mu must be held.
func (r *run) forgetFailed(failKey string) {
	if _, ok := r.failed[failKey]; !ok {
		return
	}
	delete(r.failed, failKey)
	src := failSource(failKey)
	if r.failedN[src]--; r.failedN[src] <= 0 {
		delete(r.failedN, src)
	}
}

func (r *run) alive(m message, src netip.AddrPort, iface string) {
	udn, ok := udnFromUSN(m.usn)
	if !ok {
		return
	}
	loc, err := checkLocation(m.location, src.Addr())
	if err != nil {
		r.o.Log.Debug(r.ctx, "ssdp location refused", slog.String(logx.KeyHost, src.Addr().String()))
		return
	}
	key := strings.ToLower(udn)
	sum := sha256.Sum256([]byte(m.location))
	failKey := src.Addr().WithZone("").String() + " " + hex.EncodeToString(sum[:16])
	now := r.o.Now()
	expires := now.Add(ttl(m.maxAge))
	r.mu.Lock()
	if e := r.known[key]; e != nil && e.src == src.Addr().WithZone("") && e.location == m.location {
		e.expires = expires
		a := e.ann
		a.Expires = expires
		r.mu.Unlock()
		r.emit(a)
		return
	}
	_, busy := r.pending[key]
	t, bad := r.failed[failKey]
	// The failure memory is bounded too: one host can send any number of
	// distinct locations. When it is full, expired entries go first, and
	// then no new fetch starts until some entry expires.
	// One source may hold only maxFailedPerSource entries; at that cap no
	// fetch starts for it, so the other hosts still get theirs.
	if !bad && (len(r.failed) >= r.o.MaxDevices || r.failedN[failSource(failKey)] >= maxFailedPerSource) {
		r.sweepFailed(now)
		if len(r.failed) >= r.o.MaxDevices || r.failedN[failSource(failKey)] >= maxFailedPerSource {
			busy = true
		}
	}
	if busy || (bad && t.After(now)) || len(r.known)+len(r.pending) >= r.o.MaxDevices {
		r.mu.Unlock()
		return
	}
	r.pending[key] = struct{}{}
	r.mu.Unlock()
	r.wg.Go(func() { r.fetchAndAnnounce(key, failKey, m, src, iface, loc, expires) })
}

func (r *run) fetchAndAnnounce(key, failKey string, m message, src netip.AddrPort, iface string, loc location, expires time.Time) {
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-r.ctx.Done():
		return
	}
	d, err := r.fetch(r.ctx, fetchURL(src.Addr(), loc))
	udn, _ := udnFromUSN(m.usn)
	if err == nil && (!strings.EqualFold(d.udn, udn) || !d.contentDirectory) {
		err = errDescription
	}
	r.mu.Lock()
	delete(r.pending, key)
	if err != nil {
		r.rememberFailed(failKey, r.o.Now().Add(r.o.FailTTL))
		r.mu.Unlock()
		if r.ctx.Err() == nil {
			r.o.Log.Debug(r.ctx, "ssdp description failed", slog.String(logx.KeyHost, src.Addr().String()), slog.Any(logx.KeyErr, err))
		}
		return
	}
	a := registry.Announcement{
		Source:  registry.SSDP,
		Kind:    "upnp",
		ID:      d.udn,
		Name:    d.friendlyName,
		Addrs:   []netip.AddrPort{netip.AddrPortFrom(src.Addr(), loc.port)},
		Path:    loc.uri,
		Model:   d.modelName,
		Iface:   iface,
		Expires: expires,
	}
	if d.manufacturer != "" {
		a.Attrs = map[string]string{"manufacturer": d.manufacturer}
	}
	r.known[key] = &entry{src: src.Addr().WithZone(""), location: m.location, ann: a, expires: expires}
	r.mu.Unlock()
	r.emit(a)
}

func errAttr(err error) slog.Attr { return slog.Any(logx.KeyErr, err) }
