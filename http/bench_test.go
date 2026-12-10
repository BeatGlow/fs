package http_test

import (
	"fmt"
	"io"
	nethttp "net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
)

func bigTree(n int) fstest.MapFS {
	fsys := fstest.MapFS{"data/blob.bin": {Data: content(4 << 20), ModTime: mod}}
	for i := range n {
		if i%10 == 0 {
			fsys[fmt.Sprintf("big/sub-%05d/.keep", i)] = &fstest.MapFile{ModTime: mod}
			continue
		}
		fsys[fmt.Sprintf("big/file name %05d.dat", i)] = &fstest.MapFile{Data: make([]byte, i*37), ModTime: mod}
	}
	return fsys
}

// cachedListings returns Intercept hooks that answer GETs of directory URLs
// from memory, so a benchmark measures the client and not the fake server's
// listing generator. The first request for a URL renders it through gen.
func cachedListings(b *testing.B, flavor idxtest.Flavor, fsys fstest.MapFS) func(nethttp.ResponseWriter, *nethttp.Request) bool {
	b.Helper()
	gen := idxtest.New(fsys, idxtest.Options{Flavor: flavor})
	b.Cleanup(gen.Close)
	var mu sync.Mutex
	type page struct {
		ct   string
		body []byte
	}
	pages := map[string]page{}
	return func(w nethttp.ResponseWriter, r *nethttp.Request) bool {
		if r.Method != nethttp.MethodGet || !strings.HasSuffix(r.URL.Path, "/") {
			return false
		}
		mu.Lock()
		pg, ok := pages[r.URL.Path]
		if !ok {
			resp, err := nethttp.Get(gen.URL + r.URL.Path) //nolint:gosec // URL of the local test server
			if err != nil {
				mu.Unlock()
				return false
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			pg = page{resp.Header.Get("Content-Type"), body}
			pages[r.URL.Path] = pg
		}
		mu.Unlock()
		w.Header().Set("Content-Type", pg.ct)
		w.Header().Set("Content-Length", strconv.Itoa(len(pg.body)))
		_, _ = w.Write(pg.body)
		return true
	}
}

func benchFS(b *testing.B, flavor idxtest.Flavor, n int, opts ...pfs.OpenOption) *http.FS {
	b.Helper()
	fsys := bigTree(n)
	srv := idxtest.New(fsys, idxtest.Options{Flavor: flavor, Intercept: cachedListings(b, flavor, fsys)})
	b.Cleanup(srv.Close)
	f, err := http.Dial(b.Context(), srv.URL+"/", append([]pfs.OpenOption{http.WithProxy(func(*nethttp.Request) (*url.URL, error) { return nil, nil })}, opts...)...)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = f.Close() })
	return f
}

func BenchmarkStat(b *testing.B) {
	f := benchFS(b, idxtest.NginxJSON, 10)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.Stat("data/blob.bin"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadDir(b *testing.B) {
	for _, tc := range []struct {
		name   string
		flavor idxtest.Flavor
		n      int
	}{
		{"json-1500", idxtest.NginxJSON, 1500},
		{"json-20000", idxtest.NginxJSON, 20000},
		{"nginxhtml-1500", idxtest.NginxHTML, 1500},
		{"generic-1500", idxtest.Generic, 1500},
		{"generic-20000", idxtest.Generic, 20000},
	} {
		b.Run(tc.name, func(b *testing.B) {
			f := benchFS(b, tc.flavor, tc.n)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := f.ReadDir("big"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkStatMissingReadDir(b *testing.B) {
	f := benchFS(b, idxtest.Generic, 1500, http.WithStatMissing())
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.ReadDir("big"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadAt(b *testing.B) {
	f := benchFS(b, idxtest.NginxJSON, 10)
	h, err := f.OpenContext(b.Context(), "data/blob.bin")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	for _, sz := range []int{4 << 10, 64 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("%dKiB", sz>>10), func(b *testing.B) {
			p := make([]byte, sz)
			b.ReportAllocs()
			b.SetBytes(int64(sz))
			for i := 0; b.Loop(); i++ {
				if _, err := h.ReadAtContext(b.Context(), p, int64(i%3)*int64(sz)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSequentialRead(b *testing.B) {
	f := benchFS(b, idxtest.NginxJSON, 10)
	b.ReportAllocs()
	b.SetBytes(4 << 20)
	buf := make([]byte, 32<<10)
	for b.Loop() {
		h, err := f.OpenContext(b.Context(), "data/blob.bin")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{h}, buf); err != nil {
			b.Fatal(err)
		}
		_ = h.Close()
	}
}
