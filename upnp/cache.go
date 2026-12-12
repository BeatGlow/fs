package upnp

import (
	"context"
	"sync"
	"time"
)

// maxCachedListings bounds the containers kept in the listing cache.
const maxCachedListings = 1024

// listingCache keeps recent container listings, bounded by the number of
// listings, the total number of entries and their total estimated memory,
// evicting the least recently used. Fetches of the same container share one request.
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

	// Guarded by the cache lock.
	waiters   int
	finished  bool // the fetch returned
	abandoned bool // every waiter left; the fetch was cancelled
	cancel    context.CancelFunc
}

// newListingCache returns a cache for listings of at most maxChildren
// entries and maxListing estimated bytes each; it keeps twice the entries
// and twice the bytes of one such listing.
func newListingCache(maxChildren int, maxListing int64) *listingCache {
	return &listingCache{
		maxEntries: max(2*maxChildren, 1),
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

// expire marks every cached listing as not fresh, so the next lookup asks the
// server whether its SystemUpdateID moved before it reuses one.
func (c *listingCache) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.m {
		l.fetched = time.Time{}
	}
}

// do fetches the listing of id with fetch, unless a fetch of id is already
// running, in which case it waits for that one. The fetch runs under a child
// of base, the FS lifetime, so one caller giving up does not fail the
// others; ctx only bounds this caller's wait. When the last waiter gives up
// the fetch is cancelled, its result is not cached, and the next caller
// starts a new fetch.
func (c *listingCache) do(ctx context.Context, base context.Context, id string, fetch func(context.Context, string) (*listing, error)) (*listing, error) {
	c.mu.Lock()
	f, running := c.flights[id]
	if !running {
		fctx, cancel := context.WithCancel(base)
		f = &flight{done: make(chan struct{}), cancel: cancel}
		c.flights[id] = f
		go func() {
			l, err := fetch(fctx, id)
			cancel()
			c.mu.Lock()
			f.finished = true
			if c.flights[id] == f {
				delete(c.flights, id)
			}
			if err == nil && !f.abandoned {
				c.putLocked(id, l)
			}
			c.mu.Unlock()
			f.l, f.err = l, err
			close(f.done)
		}()
	}
	f.waiters++
	c.mu.Unlock()
	select {
	case <-f.done:
		return f.l, f.err
	case <-ctx.Done():
		c.mu.Lock()
		f.waiters--
		if f.waiters == 0 && !f.finished {
			f.abandoned = true
			if c.flights[id] == f {
				delete(c.flights, id)
			}
			f.cancel()
		}
		c.mu.Unlock()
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
