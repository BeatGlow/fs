package mdns

import (
	"cmp"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/BeatGlow/fs/discover/internal/netx"
	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/logx"
)

// Defaults applied by Config.resolved.
const (
	defaultMaxInterval  = 30 * time.Second
	continuousInterval  = time.Hour // RFC 6762 section 5.2 cap for continuous browsing
	defaultMaxPacket    = 9000
	defaultMaxInstances = 1024
	defaultMaxTXTBytes  = 4096
	defaultSourceRate   = 100
	linkRefresh         = 30 * time.Second
	packetQueue         = 256
)

// Config configures a [Backend]. The zero value browses every service type on
// every suitable interface with one-shot queries.
type Config struct {
	// Network supplies interfaces and sockets. Default: the operating
	// system's.
	Network Network

	// Interfaces names the interfaces to use. Default: every interface that
	// is up, multicast-capable, not loopback and not virtual (see
	// VirtualInterfaces).
	Interfaces []string

	// VirtualInterfaces includes interfaces that look virtual (point-to-point
	// links, VPN tunnels, container and VM bridges). Interfaces named in
	// Interfaces are used either way. Default false: they are skipped.
	VirtualInterfaces bool

	// Kinds limits browsing to these file system kinds. Default: all.
	Kinds []string

	// NoIPv4 turns IPv4 off.
	NoIPv4 bool

	// NoIPv6 turns IPv6 off.
	NoIPv6 bool

	// Continuous also binds port 5353 with address reuse to receive
	// announcements and goodbyes. Where binding fails the backend keeps
	// re-querying from an ephemeral port.
	Continuous bool

	// MaxInterval caps the delay between re-queries when not listening on
	// port 5353. Queries go out at 0, 1 s, 3 s, 7 s and so on (doubling),
	// then every MaxInterval. Default 30s. Records heard on an ephemeral
	// port are remembered for at least three MaxIntervals, because
	// responders cap the TTL of replies to such queries at 10 seconds.
	MaxInterval time.Duration

	// MaxPacket drops datagrams larger than this many bytes. Default 9000.
	MaxPacket int

	// MaxInstances bounds the service instances held. Default 1024.
	MaxInstances int

	// MaxTXTBytes bounds the TXT key and value bytes kept per instance.
	// Default 4096.
	MaxTXTBytes int

	// SourceRate is the packets per second accepted from one source address.
	// Default 100; a negative value turns the limit off.
	SourceRate int

	// Logger receives debug records. The zero value logs nothing.
	Logger logx.Logger
}

func (c Config) resolved() Config {
	if c.Network == nil {
		c.Network = sysNetwork{}
	}
	if c.MaxInterval <= 0 {
		c.MaxInterval = defaultMaxInterval
	}
	if c.MaxPacket <= 0 {
		c.MaxPacket = defaultMaxPacket
	}
	if c.MaxInstances <= 0 {
		c.MaxInstances = defaultMaxInstances
	}
	if c.MaxTXTBytes <= 0 {
		c.MaxTXTBytes = defaultMaxTXTBytes
	}
	if c.SourceRate == 0 {
		c.SourceRate = defaultSourceRate
	}
	return c
}

// Backend is the mDNS discovery backend. It implements [registry.Backend].
type Backend struct {
	cfg Config
}

var _ registry.Backend = (*Backend)(nil)

// New returns a [Backend] for cfg.
func New(cfg Config) *Backend { return &Backend{cfg: cfg.resolved()} }

// Source returns [registry.MDNS].
func (*Backend) Source() registry.Source { return source }

// linkKey identifies a socket by interface name, family and mode.
type linkKey struct {
	name   string
	v6     bool
	listen bool
}

type linkState struct {
	ifc  Interface
	v6   bool
	link Link
	done chan struct{} // closed when the reader goroutine exits
}

type rx struct {
	ls   *linkState
	data []byte
	src  netip.AddrPort
	ttl  int
}

// session is the state of one Run.
type session struct {
	cfg     Config
	ctx     context.Context
	cache   *cache
	types   []svcType
	limiter *netx.Limiter
	links   map[linkKey]*linkState
	pkts    chan rx
	stop    chan struct{} // closed when the main loop ends
	wg      sync.WaitGroup
	nextQ   time.Time
	qDelay  time.Duration

	// skipLogged holds the virtual interfaces already logged as skipped, so
	// the periodic refresh logs each one once.
	skipLogged map[string]bool
}

// Run browses until ctx is done. See [registry.Backend].
func (b *Backend) Run(ctx context.Context, emit func(registry.Announcement)) error {
	cfg := b.cfg
	types := wantedTypes(cfg.Kinds)
	if len(types) == 0 {
		<-ctx.Done()
		return nil
	}
	s := &session{
		cfg:     cfg,
		ctx:     ctx,
		types:   types,
		limiter: netx.NewLimiter(cfg.SourceRate, netx.DefaultMaxSources),
		links:   map[linkKey]*linkState{},
		pkts:    make(chan rx, packetQueue),
		stop:    make(chan struct{}),
	}
	s.cache = newCache(&s.cfg, types, emit)
	defer func() {
		close(s.stop)
		for k, ls := range s.links {
			_ = ls.link.Close()
			delete(s.links, k)
		}
		s.wg.Wait()
	}()
	if err := s.refreshLinks(); err != nil {
		return err
	}
	if len(s.links) == 0 {
		return ErrNoInterface
	}
	s.loop()
	return nil
}

// loop is the single goroutine that owns the cache and emits announcements.
func (s *session) loop() {
	ctx := s.ctx
	now := time.Now()
	s.nextQ, s.qDelay = now, initialBackoff
	timer := time.NewTimer(0)
	defer timer.Stop()
	refresh := time.NewTicker(linkRefresh)
	defer refresh.Stop()
	for {
		now = time.Now()
		wake := s.tick(now)
		timer.Reset(max(wake.Sub(now), 0))
		select {
		case <-ctx.Done():
			return
		case p := <-s.pkts:
			s.handle(p, time.Now())
		case <-refresh.C:
			if err := s.refreshLinks(); err != nil {
				s.cfg.Logger.Debug(ctx, "mdns: refreshing interfaces", slog.Any(logx.KeyErr, err))
			}
		case <-timer.C:
		}
	}
}

// queryCap is the longest delay between periodic queries.
func (s *session) queryCap() time.Duration {
	if s.allListening() {
		return continuousInterval
	}
	return s.cfg.MaxInterval
}

// allListening reports whether every interface and family has a listening link.
func (s *session) allListening() bool {
	found := false
	for k, ls := range s.links {
		if k.listen {
			found = true
			continue
		}
		if _, ok := s.links[linkKey{ls.ifc.Name, ls.v6, true}]; !ok {
			return false
		}
	}
	return found
}

// tick expires records, sends the periodic and follow-up queries that are
// due, emits changed announcements and returns when it must run again.
func (s *session) tick(now time.Time) time.Time {
	qs, wake := s.cache.advance(now)
	if !now.Before(s.nextQ) {
		for _, t := range s.types {
			qs = append(qs, question{t.name, dnsmessage.TypePTR})
		}
		s.cache.askCap = s.queryCap()
		s.nextQ = now.Add(s.qDelay)
		s.qDelay = min(s.qDelay*2, s.queryCap())
	}
	if len(qs) > 0 {
		s.send(dedupe(qs), now)
	}
	return earliest(wake, s.nextQ)
}

func dedupe(qs []question) []question {
	seen := map[question]bool{}
	out := qs[:0:0]
	for _, q := range qs {
		if !seen[q] {
			seen[q] = true
			out = append(out, q)
		}
	}
	return out
}

// send multicasts qs out of every interface. Where an interface has both
// an ephemeral and a listening link it uses the ephemeral one, whose
// replies arrive by unicast. Queries from an ephemeral link are one-shot
// queries (RFC 6762 section 5.1), answered as conventional unicast DNS: a
// responder may cut such a reply at 512 bytes without setting TC, and
// avahi does not answer one that lists known answers. So each carries one
// question and no known answers. Only a listening link, used when no
// ephemeral one could be opened, sends full queries with known answers.
func (s *session) send(qs []question, now time.Time) {
	var oneShot, full [][]byte
	for k, ls := range s.links {
		if k.listen {
			if _, ok := s.links[linkKey{k.name, k.v6, false}]; ok {
				continue
			}
		}
		var msgs [][]byte
		if k.listen {
			if full == nil {
				full = buildQueries(qs, s.cache.knownAnswers(now))
			}
			msgs = full
		} else {
			if oneShot == nil {
				oneShot = oneShotQueries(qs)
			}
			msgs = oneShot
		}
		dst := group4
		if ls.v6 {
			dst = group6
		}
		for _, m := range msgs {
			if err := ls.link.Send(m, dst); err != nil {
				s.cfg.Logger.Debug(s.ctx, "mdns: send", slog.String("iface", k.name), slog.Any(logx.KeyErr, err))
			}
		}
	}
}

// handle processes one received datagram.
func (s *session) handle(p rx, now time.Time) {
	ls := p.ls
	switch {
	case len(p.data) > s.cfg.MaxPacket:
		return
	case p.ttl >= 0 && p.ttl != 255: // RFC 6762 section 11
		return
	case p.src.Port() != mdnsPort:
		return
	case !onLink(ls.ifc, p.src.Addr()):
		return
	case !s.limiter.Allow(p.src.Addr(), now):
		return
	}
	recs, ok := parseResponse(p.data, 4*maxRecordsPerPacket)
	if !ok {
		return
	}
	var floor time.Duration
	if !isListening(ls) {
		floor = 3 * s.cfg.MaxInterval
	}
	s.cache.ingest(recs, ls.ifc, floor, now)
}

// maxRecordsPerPacket bounds records examined per datagram, times four
// sections.
const maxRecordsPerPacket = 128

func isListening(ls *linkState) bool { return ls.link.Listening() }

// logSkipped logs, once per interface, each virtual interface that selection
// leaves out only because it is virtual.
func (s *session) logSkipped(all []Interface) {
	if len(s.cfg.Interfaces) > 0 || s.cfg.VirtualInterfaces {
		return
	}
	for _, ifc := range selectInterfaces(all, nil, true) {
		if !netx.IsVirtual(ifc.Name, ifc.Flags) || s.skipLogged[ifc.Name] {
			continue
		}
		if s.skipLogged == nil {
			s.skipLogged = map[string]bool{}
		}
		s.skipLogged[ifc.Name] = true
		s.cfg.Logger.Debug(s.ctx, "mdns: skipping virtual interface", slog.String(logx.KeyInterface, ifc.Name))
	}
}

// refreshLinks opens links for interfaces that appeared and closes those
// that went away.
func (s *session) refreshLinks() error {
	all, err := s.cfg.Network.Interfaces()
	if err != nil {
		return err
	}
	want := map[linkKey]Interface{}
	s.logSkipped(all)
	for _, ifc := range selectInterfaces(all, s.cfg.Interfaces, s.cfg.VirtualInterfaces) {
		for _, v6 := range []bool{false, true} {
			if (v6 && s.cfg.NoIPv6) || (!v6 && s.cfg.NoIPv4) || !hasFamily(ifc, v6) {
				continue
			}
			want[linkKey{ifc.Name, v6, false}] = ifc
			if s.cfg.Continuous {
				want[linkKey{ifc.Name, v6, true}] = ifc
			}
		}
	}
	for k, ls := range s.links {
		select {
		case <-ls.done: // the reader ended: the socket failed
			s.dropLink(ls)
			continue
		default:
		}
		if _, ok := want[k]; !ok {
			s.dropLink(ls)
		}
	}
	keys := make([]linkKey, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b linkKey) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmpBool(a.v6, b.v6), cmpBool(a.listen, b.listen))
	})
	for _, k := range keys {
		if _, ok := s.links[k]; ok {
			continue
		}
		link, err := s.cfg.Network.Open(want[k], k.v6, k.listen)
		if err != nil {
			s.cfg.Logger.Debug(s.ctx, "mdns: opening link", slog.String("iface", k.name), slog.Bool("listen", k.listen), slog.Any(logx.KeyErr, err))
			continue
		}
		ls := &linkState{ifc: want[k], v6: k.v6, link: link, done: make(chan struct{})}
		s.links[k] = ls
		s.wg.Add(1)
		go s.read(ls)
	}
	return nil
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// dropLink closes ls and forgets it.
func (s *session) dropLink(ls *linkState) {
	for k, v := range s.links {
		if v == ls {
			delete(s.links, k)
		}
	}
	_ = ls.link.Close()
}

// read receives datagrams from ls and queues copies for the main loop. A
// full queue drops the datagram, so a flood cannot stall the loop.
func (s *session) read(ls *linkState) {
	defer s.wg.Done()
	defer close(ls.done)
	buf := make([]byte, s.cfg.MaxPacket+1)
	for {
		pkt, err := ls.link.Recv(buf)
		if err != nil {
			return
		}
		if pkt.Truncated || len(pkt.Data) > s.cfg.MaxPacket {
			continue
		}
		select {
		case s.pkts <- rx{ls: ls, data: slices.Clone(pkt.Data), src: pkt.Src, ttl: pkt.TTL}:
		case <-s.stop:
			return
		default:
		}
	}
}
