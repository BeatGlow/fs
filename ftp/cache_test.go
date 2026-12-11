package ftp

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/list"
)

func TestCachedEntry(t *testing.T) {
	t.Parallel()
	for _, n := range []int{3, dirIndexMin, 5 * dirIndexMin} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			ents := make([]list.Entry, n)
			for i := range ents {
				ents[i] = list.Entry{Name: fmt.Sprintf("f%d", i), Size: int64(i)}
			}
			// A duplicate name: the first entry wins.
			ents = append(ents, list.Entry{Name: "f1", Size: 999})
			c := &core{}
			c.cacheDir("/d", ents)
			for range 2 { // the second round uses the built index
				for i := range n {
					e, found, ok := c.cachedEntry("/d", fmt.Sprintf("f%d", i))
					if !ok || !found || e.Size != int64(i) {
						t.Fatalf("f%d = %+v, found %v, cached %v", i, e, found, ok)
					}
				}
				if _, found, ok := c.cachedEntry("/d", "nope"); found || !ok {
					t.Errorf("missing name: found %v, cached %v", found, ok)
				}
				if _, _, ok := c.cachedEntry("/other", "f0"); ok {
					t.Error("unlisted directory reported as cached")
				}
			}
		})
	}
}

func cacheEntries(c *core) int {
	c.dirMu.Lock()
	defer c.dirMu.Unlock()
	n := 0
	for _, d := range c.dirs {
		n += len(d.ents)
	}
	return n
}

func TestCacheDirBudget(t *testing.T) {
	t.Parallel()
	ents := func(n int) []list.Entry { return make([]list.Entry, n) }
	t.Run("total stays within the budget", func(t *testing.T) {
		t.Parallel()
		c := &core{}
		for i := range 70 {
			c.cacheDir(fmt.Sprintf("/d%d", i), ents(dirCacheBudget/4))
			if n := cacheEntries(c); n > dirCacheBudget {
				t.Fatalf("after %d listings the cache holds %d entries, budget %d", i+1, n, dirCacheBudget)
			}
		}
		if _, _, ok := c.cachedEntry("/d69", "x"); !ok {
			t.Error("the newest listing was evicted")
		}
		if _, _, ok := c.cachedEntry("/d0", "x"); ok {
			t.Error("the oldest listing is still cached")
		}
	})
	t.Run("listing count is bounded", func(t *testing.T) {
		t.Parallel()
		c := &core{}
		for i := range 3 * dirCacheMax {
			c.cacheDir(fmt.Sprintf("/d%d", i), ents(1))
		}
		if len(c.dirs) > dirCacheMax {
			t.Errorf("%d listings cached, max %d", len(c.dirs), dirCacheMax)
		}
	})
	t.Run("a listing over the budget is not cached", func(t *testing.T) {
		t.Parallel()
		c := &core{}
		c.cacheDir("/small", ents(3))
		c.cacheDir("/huge", ents(dirCacheBudget+1))
		if _, _, ok := c.cachedEntry("/huge", "x"); ok {
			t.Error("a listing over the whole budget was cached")
		}
		if _, _, ok := c.cachedEntry("/small", "x"); !ok {
			t.Error("the small listing was dropped by the huge one")
		}
	})
	t.Run("one listing may use the whole budget", func(t *testing.T) {
		t.Parallel()
		c := &core{}
		c.cacheDir("/small", ents(3))
		c.cacheDir("/big", ents(dirCacheBudget))
		if _, _, ok := c.cachedEntry("/big", "x"); !ok {
			t.Error("a listing of exactly the budget was not cached")
		}
		if _, _, ok := c.cachedEntry("/small", "x"); ok {
			t.Error("the small listing was kept beyond the budget")
		}
	})
	t.Run("bytes stay within the budget", func(t *testing.T) {
		t.Parallel()
		c := &core{}
		long := strings.Repeat("n", 1<<20)
		for i := range 64 {
			c.cacheDir(fmt.Sprintf("/d%d", i), []list.Entry{{Name: long}})
			c.dirMu.Lock()
			total := 0
			for _, d := range c.dirs {
				total += d.bytes
			}
			c.dirMu.Unlock()
			if total > dirCacheBytes {
				t.Fatalf("after %d listings the cache holds about %d bytes, budget %d", i+1, total, dirCacheBytes)
			}
		}
		if _, _, ok := c.cachedEntry("/d63", "x"); !ok {
			t.Error("the newest listing was evicted")
		}
	})
	t.Run("the cache holds a copy of exact length", func(t *testing.T) {
		t.Parallel()
		c := &core{}
		in := make([]list.Entry, 2, 100)
		in[0].Name = "a"
		c.cacheDir("/d", in)
		in[0].Name = "changed" // what resolveUnknown does to its slice
		c.dirMu.Lock()
		got := c.dirs["/d"].ents
		c.dirMu.Unlock()
		if cap(got) != 2 || got[0].Name != "a" {
			t.Errorf("cached slice has cap %d and first name %q, want an exact copy", cap(got), got[0].Name)
		}
	})
	t.Run("expired listings go on the next insert", func(t *testing.T) {
		t.Parallel()
		c := &core{}
		c.cacheDir("/old", ents(100))
		c.dirMu.Lock()
		c.dirs["/old"].at = time.Now().Add(-2 * dirCacheTTL)
		c.dirMu.Unlock()
		c.cacheDir("/new", ents(1))
		if n := cacheEntries(c); n != 1 {
			t.Errorf("cache holds %d entries after the insert, want 1 (expired listing dropped)", n)
		}
	})
}
