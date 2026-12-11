package netx

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

// DefaultMaxSources is the number of sources a discovery backend's [Limiter]
// tracks.
const DefaultMaxSources = 4096

// Limiter is a token bucket per source address over a bounded set of
// sources, so a flooding host can use neither much CPU nor much memory. The
// source seen least recently is forgotten first. It is safe for concurrent
// use.
type Limiter struct {
	mu         sync.Mutex
	rate       float64 // tokens per second; <= 0 turns the limiter off
	burst      float64
	maxSources int
	byAddr     map[netip.Addr]*list.Element
	lru        *list.List // front is the most recently seen source
}

type bucket struct {
	addr   netip.Addr
	tokens float64
	last   time.Time
}

// NewLimiter returns a [Limiter] that lets each source send perSecond packets
// a second, with a burst of the same size, and tracks at most maxSources
// sources. A perSecond of zero or less allows everything.
func NewLimiter(perSecond, maxSources int) *Limiter {
	return &Limiter{
		rate:       float64(perSecond),
		burst:      float64(max(perSecond, 1)),
		maxSources: max(maxSources, 1),
		byAddr:     map[netip.Addr]*list.Element{},
		lru:        list.New(),
	}
}

// Allow reports whether a packet from addr at time now is within budget,
// and spends a token if it is. The zone of addr is ignored.
func (l *Limiter) Allow(addr netip.Addr, now time.Time) bool {
	if l.rate <= 0 {
		return true
	}
	addr = addr.WithZone("")
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.byAddr[addr]; ok {
		l.lru.MoveToFront(el)
		b := el.Value.(*bucket) //nolint:forcetypeassert // the list holds only buckets
		b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
		b.last = now
		if b.tokens < 1 {
			return false
		}
		b.tokens--
		return true
	}
	if l.lru.Len() >= l.maxSources {
		oldest := l.lru.Back()
		delete(l.byAddr, oldest.Value.(*bucket).addr) //nolint:forcetypeassert // the list holds only buckets
		l.lru.Remove(oldest)
	}
	l.byAddr[addr] = l.lru.PushFront(&bucket{addr: addr, tokens: l.burst - 1, last: now})
	return true
}

// Sources returns the number of sources tracked.
func (l *Limiter) Sources() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lru.Len()
}
