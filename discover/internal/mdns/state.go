package mdns

import (
	"cmp"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/BeatGlow/fs/discover/internal/registry"
)

const (
	goodbyeGrace   = time.Second      // RFC 6762 section 10.1
	maxAddrs       = 16               // addresses kept per host
	txtWait        = 2 * time.Second  // how long a resolved instance waits for its TXT
	unresolvedTTL  = 30 * time.Second // an instance without SRV is dropped after this
	flushAge       = time.Second      // RFC 6762 section 10.2
	initialBackoff = time.Second      // first re-ask delay for one question
	farFuture      = 1000 * time.Hour // "no deadline"
)

// rr tracks the lifetime of one cached record.
type rr struct {
	seen  time.Time
	exp   time.Time
	ttl   time.Duration
	stage int // refresh queries sent so far, 0 to 4
}

// set records a fresh copy of the record with the given TTL. A zero TTL is a
// goodbye: the record lingers for goodbyeGrace and is never refreshed.
func (r *rr) set(now time.Time, ttl time.Duration) {
	r.seen, r.ttl, r.stage = now, ttl, 0
	r.exp = now.Add(ttl)
	if ttl == 0 {
		r.exp = now.Add(goodbyeGrace)
		r.stage = 4
	}
}

// refreshAt returns when the next refresh query is due (80, 85, 90 and 95
// percent of the TTL plus up to 2 percent of jitter, RFC 6762 section 5.2), or
// the zero time when all were sent.
func (r *rr) refreshAt() time.Time {
	if r.stage >= 4 {
		return time.Time{}
	}
	frac := 0.80 + 0.05*float64(r.stage) + 0.02*rand.Float64() //nolint:gosec // jitter, not security
	return r.seen.Add(time.Duration(float64(r.ttl) * frac))
}

func (r *rr) goodbye() bool { return r.stage >= 4 && r.exp.Sub(r.seen) <= goodbyeGrace }

type srvRec struct {
	rr
	target string // lower case, trailing dot
	port   uint16
	prio   uint16
	weight uint16
}

type txtRec struct {
	rr
	kv map[string]string
}

type addrRec struct {
	rr
	addr   netip.Addr
	iface  string
	onLink bool // inside a prefix of iface, or link-local
}

type instance struct {
	key   string // lower-case full name
	full  string // full name as received
	label string // instance label as received
	typ   *svcType
	ptr   rr
	srv   *srvRec
	txt   *txtRec
	iface string
	first time.Time
	dirty bool
	state *emitted
}

// emitted remembers what was last reported for an instance.
type emitted struct {
	sig string
	exp time.Time
}

type host struct {
	addrs []*addrRec
	users map[string]struct{} // keys of instances whose SRV target is this host
}

// askState rate-limits one question: it may be asked again when interval has
// passed since last, and the interval doubles each time up to the cap.
type askState struct {
	last     time.Time
	interval time.Duration
}

type askKey struct {
	name string
	typ  dnsmessage.Type
}

// cache is the DNS-SD state. It is used from one goroutine only.
type cache struct {
	cfg     *Config
	types   map[string]*svcType
	inst    map[string]*instance
	hosts   map[string]*host
	asked   map[askKey]*askState
	askCap  time.Duration
	emit    func(registry.Announcement)
	dropped int
}

func newCache(cfg *Config, types []svcType, emit func(registry.Announcement)) *cache {
	c := &cache{
		cfg:    cfg,
		types:  map[string]*svcType{},
		inst:   map[string]*instance{},
		hosts:  map[string]*host{},
		asked:  map[askKey]*askState{},
		askCap: cfg.MaxInterval,
		emit:   emit,
	}
	for i := range types {
		c.types[types[i].name] = &types[i]
	}
	return c
}

// ingest applies the records of one response received on ifc. floor is the
// minimum TTL to remember for records of a legacy unicast reply, whose
// responders cap TTLs at 10 seconds (RFC 6762 section 6.7).
func (c *cache) ingest(recs []record, ifc Interface, floor time.Duration, now time.Time) {
	for i := range recs {
		r := &recs[i]
		ttl := time.Duration(r.ttl) * time.Second
		if r.ttl > 0 && ttl < floor {
			ttl = floor
		}
		switch r.typ {
		case dnsmessage.TypePTR:
			c.applyPTR(r, ttl, ifc, now)
		case dnsmessage.TypeSRV:
			c.applySRV(r, ttl, now)
		case dnsmessage.TypeTXT:
			c.applyTXT(r, ttl, now)
		case dnsmessage.TypeA, dnsmessage.TypeAAAA:
			c.applyAddr(r, ttl, ifc, now)
		}
	}
}

func (c *cache) applyPTR(r *record, ttl time.Duration, ifc Interface, now time.Time) {
	typ := c.types[r.name]
	if typ == nil {
		return
	}
	label, ok := instanceLabel(r.ptr, typ.name)
	if !ok {
		return
	}
	key := asciiLower(r.ptr)
	in := c.inst[key]
	if in == nil {
		if r.ttl == 0 || len(c.inst) >= c.cfg.MaxInstances {
			if r.ttl != 0 {
				c.dropped++
			}
			return
		}
		in = &instance{key: key, full: r.ptr, label: label, typ: typ, first: now}
		c.inst[key] = in
	}
	in.ptr.set(now, ttl)
	in.iface = ifc.Name
	in.dirty = true
	delete(c.asked, askKey{typ.name, dnsmessage.TypePTR})
}

func (c *cache) applySRV(r *record, ttl time.Duration, now time.Time) {
	in := c.inst[r.name]
	if in == nil {
		return
	}
	target := asciiLower(r.srv.Target.String())
	if len(target) > maxNameLen || (r.srv.Port == 0 && in.typ.enrich == "") {
		return
	}
	cur := in.srv
	if cur != nil && !r.flush && target != cur.target && now.Before(cur.exp) && !better(r, cur) {
		return // a conflicting SRV for the same name: keep the better one
	}
	if cur == nil || cur.target != target {
		if _, ok := c.hosts[target]; !ok && len(c.hosts) >= 2*c.cfg.MaxInstances {
			c.dropped++
			return
		}
		c.unlink(in)
		c.link(in, target)
	}
	if in.srv == nil {
		in.srv = &srvRec{}
	}
	in.srv.target, in.srv.port = target, r.srv.Port
	in.srv.prio, in.srv.weight = r.srv.Priority, r.srv.Weight
	in.srv.set(now, ttl)
	in.dirty = true
	c.markUsersDirty(target)
	delete(c.asked, askKey{in.key, dnsmessage.TypeSRV})
}

// better reports whether SRV record r beats cur: lower priority wins, then
// higher weight (RFC 2782).
func better(r *record, cur *srvRec) bool {
	if r.srv.Priority != cur.prio {
		return r.srv.Priority < cur.prio
	}
	return r.srv.Weight > cur.weight
}

func (c *cache) applyTXT(r *record, ttl time.Duration, now time.Time) {
	in := c.inst[r.name]
	if in == nil {
		return
	}
	if in.txt == nil {
		in.txt = &txtRec{}
	}
	in.txt.kv = parseTXT(r.txt, c.cfg.MaxTXTBytes)
	in.txt.set(now, ttl)
	in.dirty = true
	if in.srv != nil {
		c.markUsersDirty(in.srv.target)
	}
	delete(c.asked, askKey{in.key, dnsmessage.TypeTXT})
}

func (c *cache) applyAddr(r *record, ttl time.Duration, ifc Interface, now time.Time) {
	h := c.hosts[r.name]
	if h == nil || !usableAddr(r.addr) {
		return
	}
	// An mDNS reflector (a router relaying between VLANs, Avahi with
	// enable-reflector) repeats records from another subnet with its own
	// on-link source address, so a host's addresses may lie outside every
	// prefix of ifc. Private ones are kept and ranked after on-link ones;
	// off-link public addresses are still dropped.
	near := onLink(ifc, r.addr)
	if !near && !r.addr.Unmap().IsPrivate() {
		return
	}
	addr := r.addr.Unmap()
	if addr.Is6() && addr.IsLinkLocalUnicast() {
		addr = addr.WithZone(ifc.Name)
	}
	v6 := addr.Is6()
	if r.flush {
		h.addrs = slices.DeleteFunc(h.addrs, func(a *addrRec) bool {
			return a.addr.Is6() == v6 && a.addr != addr && now.Sub(a.seen) > flushAge
		})
	}
	var rec *addrRec
	for _, a := range h.addrs {
		if a.addr == addr {
			rec = a
		}
	}
	if rec == nil {
		if len(h.addrs) >= maxAddrs {
			return
		}
		rec = &addrRec{addr: addr}
		h.addrs = append(h.addrs, rec)
	}
	rec.iface = ifc.Name
	rec.onLink = near
	rec.set(now, ttl)
	c.markUsersDirty(r.name)
	delete(c.asked, askKey{r.name, dnsmessage.TypeA})
	delete(c.asked, askKey{r.name, dnsmessage.TypeAAAA})
}

func (c *cache) link(in *instance, target string) {
	h := c.hosts[target]
	if h == nil {
		h = &host{users: map[string]struct{}{}}
		c.hosts[target] = h
	}
	h.users[in.key] = struct{}{}
}

func (c *cache) unlink(in *instance) {
	if in.srv == nil {
		return
	}
	if h := c.hosts[in.srv.target]; h != nil {
		delete(h.users, in.key)
		if len(h.users) == 0 {
			delete(c.hosts, in.srv.target)
		}
	}
}

func (c *cache) markUsersDirty(target string) {
	if h := c.hosts[target]; h != nil {
		for k := range h.users {
			if in := c.inst[k]; in != nil {
				in.dirty = true
			}
		}
	}
}

// expiry is when in lapses without refresh.
func (in *instance) expiry() time.Time {
	exp := in.ptr.exp
	if in.srv != nil && in.srv.exp.Before(exp) {
		exp = in.srv.exp
	}
	return exp
}

// remove drops an instance and reports it gone if it was reported.
func (c *cache) remove(in *instance) {
	if in.state != nil && in.typ.kind != "" {
		c.emit(registry.Announcement{Source: source, Kind: in.typ.kind, ID: in.key, Gone: true})
	}
	c.unlink(in)
	if in.typ.enrich != "" && in.srv != nil {
		c.markUsersDirty(in.srv.target)
	}
	delete(c.inst, in.key)
	delete(c.asked, askKey{in.key, dnsmessage.TypeSRV})
	delete(c.asked, askKey{in.key, dnsmessage.TypeTXT})
}

// maybeAsk reports whether q may be sent now and, if so, records it. When it
// may not, it lowers *wake to the time it may.
func (c *cache) maybeAsk(q question, now time.Time, wake *time.Time) bool {
	k := askKey(q)
	st := c.asked[k]
	if st == nil {
		c.asked[k] = &askState{last: now, interval: initialBackoff}
		return true
	}
	if due := st.last.Add(st.interval); now.Before(due) {
		*wake = earliest(*wake, due)
		return false
	}
	st.last = now
	st.interval = min(st.interval*2, max(c.askCap, initialBackoff))
	return true
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// advance expires records, sends refresh and missing-record questions, emits
// changed announcements and returns the questions to ask and the next time
// advance must run.
func (c *cache) advance(now time.Time) (qs []question, wake time.Time) {
	wake = now.Add(farFuture)
	for _, h := range c.hosts {
		h.addrs = slices.DeleteFunc(h.addrs, func(a *addrRec) bool { return !now.Before(a.exp) })
	}
	for _, in := range c.sortedInstances() {
		if !now.Before(in.expiry()) || (in.srv == nil && now.Sub(in.first) >= unresolvedTTL) {
			c.remove(in)
			continue
		}
		wake = earliest(wake, in.expiry())
		if in.srv == nil {
			wake = earliest(wake, in.first.Add(unresolvedTTL))
		}
		qs = c.questionsFor(in, now, &wake, qs)
		c.maybeEmit(in, now, &wake)
	}
	for _, h := range c.hosts {
		for _, a := range h.addrs {
			wake = earliest(wake, a.exp)
			if at := a.refreshAt(); !at.IsZero() {
				wake = earliest(wake, at)
			}
		}
	}
	return qs, wake
}

// sortedInstances returns the instances in key order, so output order is
// deterministic.
func (c *cache) sortedInstances() []*instance {
	out := make([]*instance, 0, len(c.inst))
	for _, in := range c.inst {
		out = append(out, in)
	}
	slices.SortFunc(out, func(a, b *instance) int { return cmp.Compare(a.key, b.key) })
	return out
}

// questionsFor appends the questions in needs: refreshes that are due and
// records it is still missing.
func (c *cache) questionsFor(in *instance, now time.Time, wake *time.Time, qs []question) []question {
	add := func(q question) []question {
		if c.maybeAsk(q, now, wake) {
			return append(qs, q)
		}
		return qs
	}
	// The label may contain dots, which cannot be packed as one label; such
	// an instance is resolved from the additional section only.
	dotted := strings.Contains(in.label, ".")
	if at := in.ptr.refreshAt(); !at.IsZero() {
		if !now.Before(at) {
			in.ptr.stage++
			qs = append(qs, question{in.typ.name, dnsmessage.TypePTR})
		} else {
			*wake = earliest(*wake, at)
		}
	}
	if dotted {
		return qs
	}
	if in.srv == nil {
		qs = add(question{in.key, dnsmessage.TypeSRV})
		return add(question{in.key, dnsmessage.TypeTXT})
	}
	if at := in.srv.refreshAt(); !at.IsZero() {
		if !now.Before(at) {
			in.srv.stage++
			qs = append(qs, question{in.key, dnsmessage.TypeSRV})
		} else {
			*wake = earliest(*wake, at)
		}
	}
	if in.txt == nil {
		qs = add(question{in.key, dnsmessage.TypeTXT})
	} else if at := in.txt.refreshAt(); !at.IsZero() {
		if !now.Before(at) {
			in.txt.stage++
			qs = append(qs, question{in.key, dnsmessage.TypeTXT})
		} else {
			*wake = earliest(*wake, at)
		}
	}
	if in.typ.enrich != "" {
		return qs
	}
	h := c.hosts[in.srv.target]
	if h == nil || len(h.addrs) == 0 {
		qs = add(question{in.srv.target, dnsmessage.TypeA})
		return add(question{in.srv.target, dnsmessage.TypeAAAA})
	}
	for _, a := range h.addrs {
		if at := a.refreshAt(); !at.IsZero() && !now.Before(at) {
			a.stage++
			t := dnsmessage.TypeA
			if a.addr.Is6() {
				t = dnsmessage.TypeAAAA
			}
			qs = append(qs, question{in.srv.target, t})
		}
	}
	return qs
}

// knownAnswers lists instance PTRs with more than half of their TTL left.
func (c *cache) knownAnswers(now time.Time) []knownAnswer {
	var out []knownAnswer
	for _, in := range c.sortedInstances() {
		left := in.ptr.exp.Sub(now)
		if in.ptr.goodbye() || left <= in.ptr.ttl/2 {
			continue
		}
		out = append(out, knownAnswer{name: in.typ.name, ptr: in.full, ttl: uint32(left / time.Second)}) //nolint:gosec // bounded by maxTTL
	}
	return out
}

// maybeEmit reports in if it is complete and changed since last reported.
func (c *cache) maybeEmit(in *instance, now time.Time, wake *time.Time) {
	if in.typ.kind == "" || in.srv == nil || in.ptr.goodbye() || !in.dirty {
		return
	}
	h := c.hosts[in.srv.target]
	if h == nil || len(h.addrs) == 0 {
		return
	}
	if in.txt == nil {
		if now.Sub(in.first) < txtWait {
			*wake = earliest(*wake, in.first.Add(txtWait))
			return
		}
	}
	a := c.announcement(in, h)
	sig := signature(a)
	in.dirty = false
	if in.state != nil && in.state.sig == sig && in.state.exp.Equal(a.Expires) {
		return
	}
	in.state = &emitted{sig: sig, exp: a.Expires}
	c.emit(a)
}

// announcement builds the report for a complete instance.
func (c *cache) announcement(in *instance, h *host) registry.Announcement {
	a := registry.Announcement{
		Source:  source,
		Kind:    in.typ.kind,
		ID:      in.key,
		Name:    cleanText(in.label, maxAttrValue),
		Host:    linkHost(in.srv.target),
		Iface:   in.iface,
		Expires: in.expiry(),
		Attrs:   map[string]string{},
	}
	if a.Name == "" {
		a.Name = strings.TrimSuffix(in.srv.target, ".")
	}
	if in.txt != nil {
		maps.Copy(a.Attrs, attrsFrom(in.txt.kv))
		if in.typ.path {
			a.Path = txtPath(in.txt.kv[txtKeyPath])
		}
		if in.typ.user {
			if u := cleanText(in.txt.kv[txtKeyUser], maxUserLen); !strings.ContainsAny(u, "@:/;") {
				a.User = u
			}
		}
	}
	// Enrichment from _device-info and _adisk instances of the same host,
	// in instance-name order so the result does not depend on map order.
	var vols map[string]string
	users := make([]string, 0, len(h.users))
	for k := range h.users {
		users = append(users, k)
	}
	slices.Sort(users)
	for _, k := range users {
		u := c.inst[k]
		if u == nil || u.typ.enrich == "" || u.txt == nil {
			continue
		}
		switch u.typ.enrich {
		case enrichDevice:
			if m := deviceModel(u.txt.kv[txtKeyModel]); m != "" && a.Model == "" {
				a.Model = m
			}
		case enrichAdisk:
			if vols == nil {
				vols = map[string]string{}
			}
			maps.Copy(vols, adiskVolumes(u.txt.kv))
		}
	}
	// The volumes stay attributes and never become the URL path: they are
	// Time Machine backup targets, and smb://host/ lists every share.
	if in.typ.kind == "smb" {
		maps.Copy(a.Attrs, vols)
	}
	a.Addrs = c.addrPorts(h, in.srv.port)
	if len(a.Attrs) == 0 {
		a.Attrs = nil
	}
	return a
}

// linkHost returns an SRV target without its trailing dot if it is a
// multicast DNS name (under ".local"), else "". A target under any other
// domain goes to the system resolver, so a LAN host could use it to point
// the URL at a name it does not own; the server then opens by its on-link
// address instead.
func linkHost(target string) string {
	h := strings.TrimSuffix(target, ".")
	if !strings.HasSuffix(h, ".local") {
		return ""
	}
	return h
}

// addrPorts orders addresses: on-link routable IPv4, on-link global IPv6,
// off-link (reflected) IPv4, off-link IPv6, link-local IPv4, link-local
// IPv6; arrival order within a class.
func (c *cache) addrPorts(h *host, port uint16) []netip.AddrPort {
	rank := func(a *addrRec) int {
		switch {
		case a.addr.IsLinkLocalUnicast() && a.addr.Is4():
			return 4
		case a.addr.IsLinkLocalUnicast():
			return 5
		case !a.onLink && a.addr.Is4():
			return 2
		case !a.onLink:
			return 3
		case a.addr.Is4():
			return 0
		}
		return 1
	}
	addrs := slices.Clone(h.addrs)
	slices.SortStableFunc(addrs, func(x, y *addrRec) int { return cmp.Compare(rank(x), rank(y)) })
	out := make([]netip.AddrPort, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, netip.AddrPortFrom(a.addr, port))
	}
	return out
}

// signature is a string that differs whenever the user-visible part of a
// changes (everything but Expires).
func signature(a registry.Announcement) string {
	var b strings.Builder
	for _, s := range []string{a.Kind, a.ID, a.Name, a.Host, a.Path, a.User, a.Domain, a.Model, a.Iface} {
		b.WriteString(s)
		b.WriteByte(0)
	}
	for _, ap := range a.Addrs {
		b.WriteString(ap.String())
		b.WriteByte(0)
	}
	keys := make([]string, 0, len(a.Attrs))
	for k := range a.Attrs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		b.WriteString(strconv.Quote(k))
		b.WriteByte('=')
		b.WriteString(strconv.Quote(a.Attrs[k]))
		b.WriteByte(0)
	}
	return b.String()
}

// deviceModel cleans a _device-info model value. Apple devices, and Samba's
// vfs_fruit imitating them, append the enclosure colour as
// "@ECOLOR=r,g,b" (for example "MacPro7,1@ECOLOR=226,226,224"); that suffix
// is dropped.
func deviceModel(v string) string {
	if i := strings.Index(v, "@ECOLOR="); i >= 0 {
		v = v[:i]
	}
	return cleanText(v, maxAttrValue)
}
