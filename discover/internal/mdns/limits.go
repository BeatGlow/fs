package mdns

import (
	"container/list"
	"net/netip"
	"time"
)

// rateLimiter is a token bucket per source address with a bounded number of
// tracked sources; the least recently seen source is forgotten first.
type rateLimiter struct {
	rate    float64 // tokens per second; <= 0 disables the limiter
	burst   float64
	maxSrcs int
	srcs    map[netip.Addr]*list.Element
	lru     *list.List // front = most recent
}

type bucket struct {
	addr   netip.Addr
	tokens float64
	last   time.Time
}

func newRateLimiter(perSecond, maxSources int) *rateLimiter {
	return &rateLimiter{
		rate:    float64(perSecond),
		burst:   float64(max(perSecond, 1)),
		maxSrcs: maxSources,
		srcs:    map[netip.Addr]*list.Element{},
		lru:     list.New(),
	}
}

// allow reports whether a packet from addr at time now is within the limit.
func (r *rateLimiter) allow(addr netip.Addr, now time.Time) bool {
	if r.rate <= 0 {
		return true
	}
	addr = addr.WithZone("")
	if el, ok := r.srcs[addr]; ok {
		r.lru.MoveToFront(el)
		b := el.Value.(*bucket)
		b.tokens = min(r.burst, b.tokens+now.Sub(b.last).Seconds()*r.rate)
		b.last = now
		if b.tokens < 1 {
			return false
		}
		b.tokens--
		return true
	}
	if r.lru.Len() >= r.maxSrcs {
		oldest := r.lru.Back()
		delete(r.srcs, oldest.Value.(*bucket).addr)
		r.lru.Remove(oldest)
	}
	r.srcs[addr] = r.lru.PushFront(&bucket{addr: addr, tokens: r.burst - 1, last: now})
	return true
}
