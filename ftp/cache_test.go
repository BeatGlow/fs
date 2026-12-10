package ftp

import (
	"fmt"
	"testing"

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
