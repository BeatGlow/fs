package netbios

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

const maxSources = 4096

// limiter is a per-source token bucket over a bounded LRU of sources, so a
// flooding host cannot use CPU or memory. It is safe for concurrent use.
type limiter struct {
	mu    sync.Mutex
	rate  float64 // tokens per second, also the burst
	byIP  map[netip.Addr]*list.Element
	order *list.List // front is most recently used
}

type bucket struct {
	ip     netip.Addr
	tokens float64
	last   time.Time
}

func newLimiter(perSecond int) *limiter {
	return &limiter{rate: float64(perSecond), byIP: make(map[netip.Addr]*list.Element), order: list.New()}
}

// allow reports whether a packet from ip at time now is within budget.
func (l *limiter) allow(ip netip.Addr, now time.Time) bool {
	ip = ip.WithZone("")
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.byIP[ip]; ok {
		b := el.Value.(*bucket)
		l.order.MoveToFront(el)
		b.tokens = min(l.rate, b.tokens+now.Sub(b.last).Seconds()*l.rate)
		b.last = now
		if b.tokens < 1 {
			return false
		}
		b.tokens--
		return true
	}
	if l.order.Len() >= maxSources {
		old := l.order.Back()
		delete(l.byIP, old.Value.(*bucket).ip)
		l.order.Remove(old)
	}
	l.byIP[ip] = l.order.PushFront(&bucket{ip: ip, tokens: l.rate - 1, last: now})
	return true
}
