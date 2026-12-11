package upnp

import (
	"context"
	"sync"
	"time"
)

// maxCachedListings bounds the containers kept in the listing cache.
const maxCachedListings = 1024

// listingCache keeps recent container listings, bounded by the number of
// listings, the total number of entries and the total bytes of DIDL-Lite
// they came from, evicting the least recently used. Fetches of the same container share one request.
type listingCache struct {
	maxEntries int
	maxBytes   int64

	mu      sync.Mutex
	m       map[string]*listing
	total   int
	bytes   int64
	clock   uint64
	flights map[string]*flight
}

type flight struct {
	done chan struct{}
	l    *listing
	err  error
}

// newListingCache returns a cache for listings of at most maxChildren
// entries and maxListing bytes each; it keeps four times the entries and
// twice the bytes of one such listing.
func newListingCache(maxChildren int, maxListing int64) *listingCache {
	return &listingCache{
		maxEntries: max(4*maxChildren, 1),
		maxBytes:   max(2*maxListing, 1),
		m:          map[string]*listing{},
		flights:    map[string]*flight{},
	}
}

// get returns the cached listing of id and when it was fetched or last
// confirmed fresh by [listingCache.touch]. The time is read under the lock,
// so it does not race with touch.
func (c *listingCache) get(id string) (*listing, time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l, ok := c.m[id]
	if !ok {
		return nil, time.Time{}, false
	}
	c.clock++
	l.used = c.clock
	return l, l.fetched, true
}

// touch marks a cached listing as fresh at t.
func (c *listingCache) touch(id string, t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.m[id]; ok {
		l.fetched = t
	}
}

// do fetches the listing of id with fetch, unless a fetch of id is already
// running, in which case it waits for that one. The fetch runs under base,
// the FS lifetime, so one caller giving up does not fail the others; ctx
// only bounds this caller's wait.
func (c *listingCache) do(ctx context.Context, base context.Context, id string, fetch func(context.Context, string) (*listing, error)) (*listing, error) {
	c.mu.Lock()
	f, running := c.flights[id]
	if !running {
		f = &flight{done: make(chan struct{})}
		c.flights[id] = f
		go func() {
			l, err := fetch(base, id)
			c.mu.Lock()
			delete(c.flights, id)
			if err == nil {
				c.putLocked(id, l)
			}
			c.mu.Unlock()
			f.l, f.err = l, err
			close(f.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-f.done:
		return f.l, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *listingCache) putLocked(id string, l *listing) {
	if old, ok := c.m[id]; ok {
		c.total -= len(old.entries)
		c.bytes -= old.bytes
		delete(c.m, id)
	}
	if len(l.entries) > c.maxEntries || l.bytes > c.maxBytes {
		return
	}
	for len(c.m) > 0 && (len(c.m) >= maxCachedListings || c.total+len(l.entries) > c.maxEntries || c.bytes+l.bytes > c.maxBytes) {
		var oldest string
		var at uint64
		first := true
		for k, v := range c.m {
			if first || v.used < at {
				oldest, at, first = k, v.used, false
			}
		}
		c.total -= len(c.m[oldest].entries)
		c.bytes -= c.m[oldest].bytes
		delete(c.m, oldest)
	}
	c.clock++
	l.used = c.clock
	c.m[id] = l
	c.total += len(l.entries)
	c.bytes += l.bytes
}
