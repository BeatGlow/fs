package fs

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// testInfo returns a regular-file info with fixed metadata.
func testInfo(name string, size int64) FileInfo {
	return cachedInfo{name: name, size: size, mode: 0o644, mod: time.Unix(1_700_000_000, 5).UTC()}
}

func testDir(names ...string) []DirEntry {
	out := make([]DirEntry, len(names))
	for i, n := range names {
		out[i] = cachedEntry{info: cachedInfo{name: n, size: int64(i), mode: 0o644, mod: time.Unix(1, 0).UTC()}}
	}
	return out
}

func TestMemoryCacheRoundTrip(t *testing.T) {
	t.Parallel()
	c := NewMemoryCache(10)
	at := time.Unix(100, 0)
	c.PutStat("id", "a", testInfo("a", 7), at)
	c.PutDir("id", "d", testDir("x", "y"), at)

	fi, gotAt, ok := c.GetStat("id", "a")
	if !ok || fi.Size() != 7 || fi.Name() != "a" || !gotAt.Equal(at) {
		t.Errorf("GetStat = %v, %v, %v", fi, gotAt, ok)
	}
	if fi.Sys() != nil {
		t.Error("cached info has a Sys value")
	}
	des, gotAt, ok := c.GetDir("id", "d")
	if !ok || len(des) != 2 || des[1].Name() != "y" || !gotAt.Equal(at) {
		t.Errorf("GetDir = %v, %v, %v", des, gotAt, ok)
	}
	// The slice is the caller's: changing it must not change the cache.
	des[0] = nil
	again, _, _ := c.GetDir("id", "d")
	if again[0] == nil {
		t.Error("changing a returned listing changed the cache")
	}
	// Stats and listings of one name are independent entries.
	if _, _, ok := c.GetDir("id", "a"); ok {
		t.Error("GetDir found a stat entry")
	}
	if _, _, ok := c.GetStat("id", "d"); ok {
		t.Error("GetStat found a listing entry")
	}
	if _, _, ok := c.GetStat("other", "a"); ok {
		t.Error("GetStat found an entry of another id")
	}
}

func TestMemoryCacheInvalidateRemovesBothKinds(t *testing.T) {
	t.Parallel()
	c := NewMemoryCache(10)
	c.PutStat("id", "a", testInfo("a", 1), time.Now())
	c.PutDir("id", "a", testDir("x"), time.Now())
	c.PutStat("id", "b", testInfo("b", 1), time.Now())
	c.Invalidate("id", "a")
	if _, _, ok := c.GetStat("id", "a"); ok {
		t.Error("stat survived Invalidate")
	}
	if _, _, ok := c.GetDir("id", "a"); ok {
		t.Error("listing survived Invalidate")
	}
	if _, _, ok := c.GetStat("id", "b"); !ok {
		t.Error("Invalidate removed another name")
	}
	c.Invalidate("id", "never-stored") // must not panic
}

func TestMemoryCacheIgnoresNilInfo(t *testing.T) {
	t.Parallel()
	c := NewMemoryCache(10)
	c.PutStat("id", "a", nil, time.Now())
	if _, _, ok := c.GetStat("id", "a"); ok {
		t.Error("nil info was stored")
	}
}

func TestMemoryCacheBound(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		limit int
		put   func(c Cache, i int)
		max   int // most entries that may be stored
	}{
		{"stats", 10, func(c Cache, i int) { c.PutStat("id", fmt.Sprint(i), testInfo("x", 1), time.Now()) }, 10},
		{"small listings", 10, func(c Cache, i int) { c.PutDir("id", fmt.Sprint(i), testDir("a", "b"), time.Now()) }, 3},
		{"limit below one is one", 0, func(c Cache, i int) { c.PutStat("id", fmt.Sprint(i), testInfo("x", 1), time.Now()) }, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := NewMemoryCache(tt.limit)
			for i := range 100 {
				tt.put(c, i)
			}
			m := c.(*memoryCache)
			m.mu.Lock()
			defer m.mu.Unlock()
			if len(m.items) > tt.max || m.ll.Len() != len(m.items) {
				t.Errorf("stored %d entries (list %d), want at most %d", len(m.items), m.ll.Len(), tt.max)
			}
			if m.used > m.limit {
				t.Errorf("used %d exceeds limit %d", m.used, m.limit)
			}
		})
	}
}

func TestMemoryCacheListingLargerThanLimitIsNotStored(t *testing.T) {
	t.Parallel()
	c := NewMemoryCache(3)
	c.PutStat("id", "keep", testInfo("keep", 1), time.Now())
	c.PutDir("id", "big", testDir("a", "b", "c"), time.Now()) // weight 4
	if _, _, ok := c.GetDir("id", "big"); ok {
		t.Error("oversized listing was stored")
	}
	if _, _, ok := c.GetStat("id", "keep"); !ok {
		t.Error("an oversized listing evicted other entries")
	}
}

func TestMemoryCacheEvictsLeastRecentlyUsed(t *testing.T) {
	t.Parallel()
	c := NewMemoryCache(3)
	put := func(n string) { c.PutStat("id", n, testInfo(n, 1), time.Now()) }
	has := func(n string) bool { _, _, ok := c.GetStat("id", n); return ok }

	put("a")
	put("b")
	put("c")
	if !has("a") { // a is now the most recently used; b the least
		t.Fatal("a missing")
	}
	put("d") // order, most recent first: d, a, c
	if has("b") {
		t.Error("b survived although it was least recently used")
	}
	put("e") // evicts c, now the least recently used
	if has("c") {
		t.Error("c survived although it was least recently used")
	}
	for _, n := range []string{"a", "d", "e"} {
		if !has(n) {
			t.Errorf("%q was evicted", n)
		}
	}
	// Storing a name again replaces it and makes it the most recent.
	put("a")
	put("f")
	if !has("a") {
		t.Error("re-put a was evicted")
	}
}

func TestMemoryCacheConcurrentUse(t *testing.T) {
	t.Parallel()
	testCacheHammer(t, NewMemoryCache(50), 8, 300)
}

// testCacheHammer calls every method of c from several goroutines over a few
// keys. Run it under -race.
func testCacheHammer(t *testing.T, c Cache, workers, rounds int) {
	t.Helper()
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range rounds {
				id := fmt.Sprint("id", (w+i)%2)
				name := fmt.Sprint("n", i%5)
				switch (w + i) % 5 {
				case 0:
					c.PutStat(id, name, testInfo(name, int64(i)), time.Now())
				case 1:
					if fi, _, ok := c.GetStat(id, name); ok && fi.Name() != name {
						t.Errorf("GetStat(%q) returned info named %q", name, fi.Name())
					}
				case 2:
					c.PutDir(id, name, testDir("a", "b", "c"), time.Now())
				case 3:
					if des, _, ok := c.GetDir(id, name); ok && len(des) != 3 {
						t.Errorf("GetDir returned %d entries, want 3", len(des))
					}
				case 4:
					c.Invalidate(id, name)
				}
			}
		})
	}
	wg.Wait()
}
