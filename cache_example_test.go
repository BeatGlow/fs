package fs_test

import (
	"fmt"
	"time"

	"github.com/BeatGlow/fs"
)

// Cached answers Stat and ReadDir from a cache for as long as an entry is
// younger than the TTL. Open and ReadFile always go to the file system. The
// key keeps the metadata of different servers apart; for a file system opened
// from a URL, pass the URL with [fs.WithCacheURL] instead.
func ExampleCached() {
	library := fs.NewMemory(map[string][]byte{
		"music/a.flac":      []byte("aaaa"),
		"music/live/b.flac": []byte("bbbbbb"),
	})
	cache := fs.NewMemoryCache(10_000)
	cached := fs.Cached(library, cache, 10*time.Minute, fs.WithCacheKey("example-library"))

	// The first scan asks the file system. A second scan inside ten minutes
	// is answered from the cache.
	for range 2 {
		entries, err := fs.ReadDir(cached, "music")
		if err != nil {
			fmt.Println("readdir:", err)
			return
		}
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				fmt.Println("info:", err)
				return
			}
			fmt.Println(e.Name(), e.IsDir(), info.Size())
		}
	}

	// A scanner that knows a directory changed drops its entries early.
	fs.InvalidateCached(cached, "music")

	// Output:
	// a.flac false 4
	// live true 0
	// a.flac false 4
	// live true 0
}
