package ftp

import (
	"fmt"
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
	t.Run("huge listing is not cached", func(t *testing.T) {
		t.Parallel()
		c := &core{}
		c.cacheDir("/small", ents(3))
		c.cacheDir("/huge", ents(dirCacheBudget/4+1))
		if _, _, ok := c.cachedEntry("/huge", "x"); ok {
			t.Error("a listing over a quarter of the budget was cached")
		}
		if _, _, ok := c.cachedEntry("/small", "x"); !ok {
			t.Error("the small listing was dropped by the huge one")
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
