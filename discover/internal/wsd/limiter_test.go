package wsd

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	t.Parallel()
	l := newLimiter(10)
	now := time.Unix(1000, 0)
	a := netip.MustParseAddr("10.0.0.1")
	n := 0
	for range 100 {
		if l.allow(a, now) {
			n++
		}
	}
	if n != 10 {
		t.Errorf("burst allowed %d, want 10", n)
	}
	if !l.allow(a, now.Add(time.Second)) {
		t.Error("bucket did not refill")
	}
	if !l.allow(netip.MustParseAddr("10.0.0.2"), now) {
		t.Error("other source limited")
	}
	for i := range maxSources + 10 {
		l.allow(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), now)
	}
	if len(l.byIP) > maxSources || l.order.Len() != len(l.byIP) {
		t.Errorf("limiter holds %d sources (list %d), cap %d", len(l.byIP), l.order.Len(), maxSources)
	}
}
