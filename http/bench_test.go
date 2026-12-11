package http_test

import (
	"fmt"
	"io"
	gohttp "net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
	"github.com/BeatGlow/fs/internal/netsim"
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
func cachedListings(b *testing.B, flavor idxtest.Flavor, fsys fstest.MapFS) func(gohttp.ResponseWriter, *gohttp.Request) bool {
	b.Helper()
	gen := idxtest.New(fsys, idxtest.Options{Flavor: flavor})
	b.Cleanup(gen.Close)
	var mu sync.Mutex
	type page struct {
		ct   string
		body []byte
	}
	pages := map[string]page{}
	return func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
		if r.Method != gohttp.MethodGet || !strings.HasSuffix(r.URL.Path, "/") {
			return false
		}
		mu.Lock()
		pg, ok := pages[r.URL.Path]
		if !ok {
			resp, err := gohttp.Get(gen.URL + r.URL.Path) //nolint:gosec // URL of the local test server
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

func benchFS(b *testing.B, flavor idxtest.Flavor, n int, opts ...fs.OpenOption) *http.FS {
	b.Helper()
	fsys := bigTree(n)
	srv := idxtest.New(fsys, idxtest.Options{Flavor: flavor, Intercept: cachedListings(b, flavor, fsys)})
	b.Cleanup(srv.Close)
	f, err := http.Dial(b.Context(), srv.URL+"/", append([]fs.OpenOption{http.WithProxy(func(*gohttp.Request) (*url.URL, error) { return nil, nil })}, opts...)...)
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

// streamSize is the size of the file the streaming benchmarks read, about
// fifteen seconds of 24-bit/192 kHz FLAC.
const streamSize = 8 << 20

// streamFS serves an 8 MiB file and dials it through a netsim proxy of
// profile p with default options.
func streamFS(b *testing.B, p netsim.Profile) (*http.FS, *netsim.Proxy) {
	b.Helper()
	srv := idxtest.New(fstest.MapFS{"track.flac": {Data: content(streamSize), ModTime: mod}}, idxtest.Options{Flavor: idxtest.NginxJSON})
	b.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		b.Fatal(err)
	}
	px, err := netsim.New(u.Host, p, 1)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = px.Close() })
	u.Host = px.Addr()
	f, err := http.Dial(b.Context(), u.String()+"/", http.WithProxy(func(*gohttp.Request) (*url.URL, error) { return nil, nil }))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = f.Close() })
	return f, px
}

// BenchmarkStreamLink reads a whole file in 16 KiB reads over each simulated
// link. p99-ms and max-ms are the slowest reads, which a player's buffer
// must ride out.
func BenchmarkStreamLink(b *testing.B) {
	for _, p := range netsim.Profiles {
		b.Run(p.Name, func(b *testing.B) {
			f, _ := streamFS(b, p)
			var stats netsim.Stats
			b.SetBytes(streamSize)
			for b.Loop() {
				file, err := f.Open("track.flac")
				if err != nil {
					b.Fatal(err)
				}
				err = stats.Drain(file, 16<<10)
				_ = file.Close()
				if err != nil {
					b.Fatal(err)
				}
			}
			stats.Report(b)
		})
	}
}

// BenchmarkStreamCut drops the connection after 1 MiB and times the reads
// until data flows again.
func BenchmarkStreamCut(b *testing.B) {
	for _, p := range netsim.Profiles[:2] {
		b.Run(p.Name, func(b *testing.B) { streamCut(b, p) })
	}
}

// streamCut runs BenchmarkStreamCut over the link p.
func streamCut(b *testing.B, link netsim.Profile) {
	f, px := streamFS(b, link)
	p := make([]byte, 16<<10)
	var total time.Duration
	for b.Loop() {
		file, err := f.Open("track.flac")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(file, make([]byte, 1<<20)); err != nil {
			b.Fatal(err)
		}
		px.Cut()
		start := time.Now()
		for tries := 0; ; tries++ {
			n, err := file.Read(p)
			if n > 0 {
				break
			}
			if err != nil && tries >= 5 {
				b.Fatal(err)
			}
		}
		total += time.Since(start)
		_ = file.Close()
	}
	b.ReportMetric(float64(total)/float64(time.Millisecond)/float64(b.N), "reconnect-ms")
}
