package discover

import (
	"cmp"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/logx"
)

// Limits on what one observation may carry. Backends already limit input;
// these are checked again here because the table is the trust boundary.
const (
	maxNameBytes   = 255
	maxAddrsPerObs = 16
	maxObsPerSrv   = 16
	maxAttrs       = 64
	maxAttrBytes   = 255
	maxPathBytes   = 1024
	maxUserBytes   = 64
	maxHostBytes   = 253
)

type obsKey struct {
	src registry.Source
	id  string
}

// observation is one backend's view of a server, validated.
type observation struct {
	key    obsKey
	a      registry.Announcement
	exp    time.Time // zero: never expires
	idents []string
}

// priority orders sources for choosing names and hosts: mDNS host names are
// preferred, NetBIOS names last.
func priority(s registry.Source) int {
	switch s {
	case registry.MDNS:
		return 0
	case registry.WSD:
		return 1
	case registry.SSDP:
		return 2
	}
	return 3
}

// domainPriority prefers NetBIOS and WS-Discovery for the workgroup or domain.
func domainPriority(s registry.Source) int {
	switch s {
	case registry.NetBIOS:
		return 0
	case registry.WSD:
		return 1
	case registry.MDNS:
		return 2
	}
	return 3
}

// table merges the announcements of all backends into servers.
type table struct {
	opts Options
	cfg  *fs.OpenConfig
	log  logx.Logger

	mu      sync.RWMutex
	servers []*Server            // creation order
	entries map[string]*Server   // neighbourhood name -> server
	byObs   map[obsKey]*Server   // observation -> its server
	changed chan struct{}        // closed and replaced on every change
	opened  map[*Server]struct{} // servers with an open connection
	wake    chan struct{}        // nudges the reaper
}

func newTable(opts Options, cfg *fs.OpenConfig) *table {
	return &table{
		opts:    opts,
		cfg:     cfg,
		log:     logx.New(cfg.Logger),
		entries: map[string]*Server{},
		byObs:   map[obsKey]*Server{},
		changed: make(chan struct{}),
		opened:  map[*Server]struct{}{},
		wake:    make(chan struct{}, 1),
	}
}

// snapshot returns the current servers in creation order and a channel that
// is closed at the next change.
func (t *table) snapshot() ([]*Server, <-chan struct{}) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return slices.Clone(t.servers), t.changed
}

// snapshotInfo is snapshot with each server's info, read under one lock so
// that the infos match the servers listed. The infos are copies.
func (t *table) snapshotInfo() ([]*Server, []ServerInfo, <-chan struct{}) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	infos := make([]ServerInfo, len(t.servers))
	for i, s := range t.servers {
		infos[i] = s.info.clone()
	}
	return slices.Clone(t.servers), infos, t.changed
}

// sorted returns the current servers ordered by neighbourhood name.
func (t *table) sorted() []*Server {
	t.mu.RLock()
	out := slices.Clone(t.servers)
	t.mu.RUnlock()
	slices.SortFunc(out, func(a, b *Server) int { return cmp.Compare(a.entry, b.entry) })
	return out
}

// lookup finds a server by its neighbourhood name.
func (t *table) lookup(entry string) *Server {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.entries[entry]
}

// notify wakes everyone waiting for a change. t.mu must be held for writing.
func (t *table) notify() {
	close(t.changed)
	t.changed = make(chan struct{})
}

// openOptions returns the options for opening s: the credentials provider
// (see Server.provider; it always carries the trust decisions), the
// fingerprint pins and root CAs discover was given, the logger, then
// OpenOptions that apply to its kind.
func (t *table) openOptions(s *Server) []fs.OpenOption {
	out := []fs.OpenOption{
		fs.WithCredentials(s.provider(t.cfg.Credentials, t.opts.DiscoveredCredentials)),
	}
	if addr := s.pinnedAddr(); addr.IsValid() {
		out = append(out, fs.WithAddress(addr))
	}
	if pins := t.cfg.TrustedFingerprints(); len(pins) > 0 {
		out = append(out, fs.TrustFingerprints(pins...))
	}
	if pool := t.cfg.RootCAs(); pool != nil {
		out = append(out, fs.WithRootCAs(pool))
	}
	if t.cfg.Logger != nil {
		out = append(out, fs.WithLogger(t.cfg.Logger))
	}
	for _, o := range t.opts.OpenOptions {
		if _, err := fs.NewOpenConfig(s.kind, o); err == nil {
			out = append(out, o)
		}
	}
	return out
}

func (t *table) noteOpened(s *Server) {
	t.mu.Lock()
	t.opened[s] = struct{}{}
	t.mu.Unlock()
}

func (t *table) forgetOpened(s *Server) {
	t.mu.Lock()
	delete(t.opened, s)
	t.mu.Unlock()
}

// openedServers returns the servers with an open connection.
func (t *table) openedServers() []*Server {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]*Server, 0, len(t.opened))
	for s := range t.opened {
		out = append(out, s)
	}
	return out
}

// sanitize validates an announcement and returns it in canonical form, or
// false if it must be dropped.
func (t *table) sanitize(a registry.Announcement) (registry.Announcement, bool) {
	a.Kind = strings.ToLower(a.Kind)
	if a.Source == "" || a.ID == "" || len(a.ID) > 2*maxNameBytes || a.Kind == "" {
		return a, false
	}
	if a.Gone {
		return a, true
	}
	if len(t.opts.Kinds) > 0 && !slices.Contains(t.opts.Kinds, a.Kind) {
		return a, false
	}
	a.Name = cleanString(a.Name, maxNameBytes)
	a.Model = cleanString(a.Model, maxNameBytes)
	a.Host = validHost(a.Host)
	a.Path = cleanPath(a.Path)
	a.User = cleanUser(a.User)
	a.Domain = validDomain(a.Domain)
	addrs := make([]netip.AddrPort, 0, min(len(a.Addrs), maxAddrsPerObs))
	for _, ap := range a.Addrs {
		ad := ap.Addr()
		if !ad.IsValid() || ad.IsUnspecified() || ad.IsMulticast() || ad.IsLoopback() || slices.Contains(addrs, ap) {
			continue
		}
		if addrs = append(addrs, ap); len(addrs) == maxAddrsPerObs {
			break
		}
	}
	a.Addrs = addrs
	if a.Host == "" && len(addrs) == 0 {
		return a, false
	}
	attrs := make(map[string]string, min(len(a.Attrs), maxAttrs))
	for _, k := range slices.Sorted(mapsKeys(a.Attrs)) {
		if len(attrs) >= maxAttrs {
			break
		}
		if v := cleanString(a.Attrs[k], maxAttrBytes); k != "" && len(k) <= maxAttrBytes && k != "p" && utf8.ValidString(k) {
			attrs[k] = v
		}
	}
	a.Attrs = attrs
	return a, true
}

func mapsKeys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// cleanString returns s without control characters, truncated to limit bytes
// on a rune boundary, and "" if it is not valid UTF-8.
func cleanString(s string, limit int) string {
	if !utf8.ValidString(s) {
		return ""
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > limit {
		s = s[:limit]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return strings.TrimSpace(s)
}

// validHost returns h if it is a plausible DNS or NetBIOS host name (letters,
// digits, '-', '_' and dots between non-empty labels), without a trailing
// dot, else "".
//
// Any LAN host can announce any name, so names that point back at this
// machine or that a resolver reads as an address are refused: "localhost",
// names under ".localhost", and names whose last label is all digits or
// starts with "0x" ("127.0.0.1", "169.254.169.254", "2130706433",
// "0x7f.1"). The server then opens by its checked address instead.
func validHost(h string) string {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > maxHostBytes {
		return ""
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return ""
		}
		if !allBytes(label, func(c byte) bool { return isAlnum(c) || c == '-' || c == '_' }) {
			return ""
		}
	}
	last := strings.ToLower(labels[len(labels)-1])
	if last == "localhost" || allBytes(last, isDigit) || strings.HasPrefix(last, "0x") {
		return ""
	}
	return h
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func allBytes(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}

func validDomain(d string) string {
	if d == "" || len(d) > 63 {
		return ""
	}
	if !allBytes(d, func(c byte) bool { return isAlnum(c) || c == '-' || c == '_' || c == '.' }) {
		return ""
	}
	return d
}

func cleanPath(p string) string {
	p = cleanString(p, maxPathBytes)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if slices.Contains(strings.Split(p, "/"), "..") {
		return ""
	}
	return p
}

// cleanUser returns a user name hint that is safe in a URL user part: no
// separators and no control characters.
func cleanUser(u string) string {
	u = cleanString(u, maxUserBytes)
	if strings.ContainsAny(u, "@:/;?#%") {
		return ""
	}
	return u
}

// identities returns the keys by which two observations of the same kind
// are recognised as one host: the full host name and each address. The first
// label alone is not enough: any machine can announce "nas.evil.local".
func identities(a registry.Announcement) []string {
	var out []string
	if a.Host != "" {
		out = append(out, "n:"+strings.ToLower(a.Host))
	}
	for _, ap := range a.Addrs {
		out = append(out, "a:"+ap.Addr().WithZone("").Unmap().String())
	}
	return out
}

// serverPort returns the port the server's [Server.URL] uses: that of the
// highest priority observation that has an address.
func (s *Server) serverPort() uint16 { return s.info.Port }

// matches reports whether observation o belongs to s: same kind and host
// identity, compatible port, and a compatible path. Paths are compatible when
// equal, or when one is empty and s holds no other observation from o's
// source (so two instances of one source on one host stay apart).
func (s *Server) matches(o *observation, self *observation) bool {
	if s.kind != o.a.Kind {
		return false
	}
	if len(s.obs) == 0 || (len(s.obs) == 1 && self != nil && s.obs[self.key] == self) {
		return true // a server held only by o itself stays put
	}
	port := portOf(o.a)
	if sp := s.serverPort(); port != 0 && sp != 0 && port != sp {
		return false
	}
	overlap, sameSource := false, false
	for _, other := range s.obs {
		if other == self {
			continue
		}
		if other.key.src == o.key.src && other.key.id != o.key.id {
			sameSource = true
		}
		for _, id := range o.idents {
			if slices.Contains(other.idents, id) {
				overlap = true
			}
		}
	}
	if !overlap {
		return false
	}
	if s.info.Path == o.a.Path {
		return true
	}
	return (s.info.Path == "" || o.a.Path == "") && !sameSource
}

func portOf(a registry.Announcement) uint16 {
	if len(a.Addrs) > 0 {
		return a.Addrs[0].Port()
	}
	return 0
}

// apply merges one announcement into the table.
func (t *table) apply(a registry.Announcement) {
	a, ok := t.sanitize(a)
	if !ok {
		return
	}
	key := obsKey{a.Source, a.ID}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.byObs[key]
	if a.Gone {
		if cur != nil {
			t.dropObs(cur, key)
			t.notify()
		}
		return
	}
	o := &observation{key: key, a: a, exp: t.expiry(a, now)}
	o.idents = identities(a)
	if cur != nil {
		old := cur.obs[key]
		if cur.matches(o, old) {
			cur.obs[key] = o
			t.refresh(cur)
			t.nudge()
			return
		}
		t.dropObs(cur, key)
	}
	var target *Server
	for _, s := range t.servers {
		if s.matches(o, nil) && len(s.obs) < maxObsPerSrv {
			target = s
			break
		}
	}
	if target == nil {
		if len(t.servers) >= t.opts.MaxServers {
			t.log.Debug(context.Background(), "discover: server limit reached", slog.String(logx.KeyKind, a.Kind))
			return
		}
		target = t.newServer(o)
	}
	target.obs[key] = o
	t.byObs[key] = target
	t.refresh(target)
	t.nudge()
}

// expiry clamps the lifetime of a to the TTL limits.
func (t *table) expiry(a registry.Announcement, now time.Time) time.Time {
	if a.Expires.IsZero() {
		return time.Time{}
	}
	ttl := min(max(a.Expires.Sub(now), t.opts.MinTTL), t.opts.MaxTTL)
	return now.Add(ttl)
}

func (t *table) nudge() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// newServer creates a server for o with a unique neighbourhood name. t.mu
// must be held.
func (t *table) newServer(o *observation) *Server {
	a := o.a
	name := a.Name
	if name == "" {
		name = a.Host
	}
	if name == "" && len(a.Addrs) > 0 {
		name = a.Addrs[0].Addr().WithZone("").String()
	}
	entry := entryName(name, a.Kind)
	for i := 2; t.entries[entry] != nil; i++ {
		entry = entryName(name, a.Kind) + " (" + strconv.Itoa(i) + ")"
	}
	s := &Server{tbl: t, kind: a.Kind, entry: entry, origin: Source(o.key.src), obs: map[obsKey]*observation{}}
	s.info.FirstSeen = time.Now()
	t.servers = append(t.servers, s)
	t.entries[entry] = s
	return s
}

// dropObs removes one observation from s, and s itself when it was the last.
// t.mu must be held.
func (t *table) dropObs(s *Server, key obsKey) {
	delete(s.obs, key)
	delete(t.byObs, key)
	if len(s.obs) == 0 {
		t.servers = slices.DeleteFunc(t.servers, func(x *Server) bool { return x == s })
		delete(t.entries, s.entry)
		return
	}
	t.refresh(s)
}

// refresh recomputes s.info and s.url from its observations and notifies
// waiters when the visible content changed. t.mu must be held.
func (t *table) refresh(s *Server) {
	obs := make([]*observation, 0, len(s.obs))
	for _, o := range s.obs {
		obs = append(obs, o)
	}
	slices.SortFunc(obs, func(a, b *observation) int {
		return cmp.Or(cmp.Compare(priority(a.key.src), priority(b.key.src)), cmp.Compare(a.key.src, b.key.src), cmp.Compare(a.key.id, b.key.id))
	})
	next := ServerInfo{Kind: s.kind, FirstSeen: s.info.FirstSeen, Version: s.info.Version}
	var hostSrc registry.Source // the source of next.Host
	var domains []*observation
	domains = append(domains, obs...)
	slices.SortStableFunc(domains, func(a, b *observation) int {
		return cmp.Compare(domainPriority(a.key.src), domainPriority(b.key.src))
	})
	for _, o := range domains {
		if next.Domain == "" {
			next.Domain = o.a.Domain
		}
	}
	for _, o := range obs {
		a := o.a
		next.Name = cmp.Or(next.Name, a.Name)
		if next.Host == "" && a.Host != "" {
			next.Host, hostSrc = a.Host, o.key.src
		}
		next.Path = cmp.Or(next.Path, a.Path)
		next.User = cmp.Or(next.User, a.User)
		next.Model = cmp.Or(next.Model, a.Model)
		if next.Port == 0 {
			next.Port = portOf(a)
		}
		for _, ap := range a.Addrs {
			if len(next.Addrs) < maxAddrsPerObs && !slices.Contains(next.Addrs, ap) {
				next.Addrs = append(next.Addrs, ap)
			}
		}
		if !slices.Contains(next.Sources, Source(o.key.src)) {
			next.Sources = append(next.Sources, Source(o.key.src))
		}
	}
	for i := len(obs) - 1; i >= 0; i-- { // lowest priority first, so higher overrides
		for k, v := range obs[i].a.Attrs {
			if next.Attrs == nil {
				next.Attrs = map[string]string{}
			}
			next.Attrs[k] = v
		}
	}
	if next.Name == "" {
		next.Name = next.Host
	}
	if s.info.ID != "" {
		next.ID = s.info.ID // stable for the server's lifetime
	} else {
		next.ID = serverID(next)
	}
	if s.pin == nil {
		s.pin = &urlPin{host: next.Host, name: next.Name, port: next.Port, path: next.Path, user: next.User, domain: next.Domain}
		if len(next.Addrs) > 0 {
			if !pinnableHost(hostSrc, next.Host) {
				s.pin.host = "" // the URL uses an observed address, never a bare name
			}
			s.pin.addr = next.Addrs[0]
			for _, ap := range next.Addrs {
				if next.Port == 0 || ap.Port() == next.Port {
					s.pin.addr = ap
					break
				}
			}
		}
	}
	s.pin.apply(&next)
	if s.url != nil && next.equalContent(s.info) {
		return
	}
	next.Version++
	urlInfo := next
	if s.pin.host == "" {
		urlInfo.Host = "" // the URL uses the pinned address
	}
	s.info, s.url = next, buildURL(urlInfo)
	t.notify()
}

// pinnableHost reports whether a server may be opened by the host name h
// that source src announced. Only an mDNS ".local" name qualifies: it names
// the server for known_hosts, certificate and NTLM checks, and the
// connection itself goes to the observed address ([fs.WithAddress]), so the
// name is never resolved through unicast DNS. A bare NetBIOS or WS-Discovery
// name is not a safe identity, so such a server is opened by the address it
// answered from. A later mDNS name does not replace that: any host on the
// link can send it.
func pinnableHost(src registry.Source, h string) bool {
	return src == registry.MDNS && strings.HasSuffix(strings.ToLower(h), ".local")
}

// urlPin holds the fields of a server's URL as its first observation set
// them. Later observations, which any machine on the network can send, must
// not redirect the URL of a server the application already knows, so refresh
// puts these back over whatever it merged.
type urlPin struct {
	host, name, path, user, domain string
	port                           uint16
	addr                           netip.AddrPort // the observed address: the URL host when host is empty, else the connection target
}

// apply overwrites the URL fields of next with the pinned ones. The domain
// is part of the URL only with a user name; without one it stays a hint that
// later observations may fill in.
func (p *urlPin) apply(next *ServerInfo) {
	next.Port, next.Path, next.User = p.port, p.path, p.user
	if p.host != "" {
		next.Host = p.host
	}
	if p.user != "" {
		next.Domain = p.domain
	}
	if p.addr.IsValid() {
		next.Addrs = slices.DeleteFunc(next.Addrs, func(ap netip.AddrPort) bool { return ap == p.addr })
		next.Addrs = slices.Insert(next.Addrs, 0, p.addr)
	}
}

// serverID names a server by kind, host identity and path.
func serverID(i ServerInfo) string {
	host := strings.ToLower(i.Host)
	if label, _, ok := strings.Cut(host, "."); ok {
		host = label
	}
	if host == "" && len(i.Addrs) > 0 {
		host = i.Addrs[0].Addr().WithZone("").String()
	}
	return i.Kind + "://" + host + i.Path
}

// expireDue removes observations whose time has come and returns the next
// expiry, or the zero time.
func (t *table) expireDue(now time.Time) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	var next time.Time
	changed := false
	for _, s := range slices.Clone(t.servers) {
		for key, o := range s.obs {
			if o.exp.IsZero() {
				continue
			}
			if !now.Before(o.exp) {
				t.dropObs(s, key)
				changed = true
				continue
			}
			if next.IsZero() || o.exp.Before(next) {
				next = o.exp
			}
		}
	}
	if changed {
		t.notify()
	}
	return next
}

// reap removes expired observations until ctx is done.
func (t *table) reap(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		now := time.Now()
		next := t.expireDue(now)
		d := time.Hour
		if !next.IsZero() {
			d = max(next.Sub(now), 0)
		}
		timer.Reset(d)
		select {
		case <-ctx.Done():
			return
		case <-t.wake:
		case <-timer.C:
		}
	}
}
