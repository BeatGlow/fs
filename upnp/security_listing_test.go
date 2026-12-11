package upnp

import (
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx/memnet"
	"github.com/BeatGlow/fs/upnp/internal/desc"
	"github.com/BeatGlow/fs/upnp/internal/didl"
	"github.com/BeatGlow/fs/upnp/internal/upnptest"
)

// hostRecorder is a RoundTripper that records the host of every request.
type hostRecorder struct {
	next http.RoundTripper

	mu    sync.Mutex
	hosts []string
}

func (h *hostRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.hosts = append(h.hosts, r.URL.Host)
	h.mu.Unlock()
	return h.next.RoundTrip(r)
}

func (h *hostRecorder) seen() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.hosts)
}

// TestControlURLHostPolicy checks that the control URL, absolute or made
// absolute by URLBase, obeys the host policy like every other server URL.
func TestControlURLHostPolicy(t *testing.T) {
	t.Parallel()
	const other = "other.test:80"
	for _, tc := range []struct {
		name      string
		control   string
		urlBase   string
		opts      []fs.OpenOption
		wantErr   error
		wantOther bool // a request went to the other host
	}{
		{"absolute control, other host", "http://" + other + "/ctl/ContentDir", "", nil, ErrHostPolicy, false},
		{"URLBase, other host", "/ctl/ContentDir", "http://" + other + "/", nil, ErrHostPolicy, false},
		{"absolute control, same host other port", "http://mem.test:8200/ctl/ContentDir", "", nil, nil, false},
		{"URLBase, same host", "/ctl/ContentDir", "http://mem.test:80/", nil, nil, false},
		{"absolute control, cross host allowed", "http://" + other + "/ctl/ContentDir", "", []fs.OpenOption{WithCrossHost()}, nil, true},
		{"URLBase, cross host allowed", "/ctl/ContentDir", "http://" + other + "/", []fs.OpenOption{WithCrossHost()}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ln := memnet.NewListener()
			s := upnptest.NewOn(library(), ln)
			t.Cleanup(s.Close)
			s.ControlPath, s.URLBase = tc.control, tc.urlBase
			rec := &hostRecorder{next: ln.Transport()}
			opts := append([]fs.OpenOption{WithTransport(rec)}, tc.opts...)
			f, err := Dial(t.Context(), s.DescURL(), opts...)
			if err == nil {
				t.Cleanup(func() { _ = f.Close() })
			}
			switch {
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Dial error = %v, want %v", err, tc.wantErr)
				}
			case err != nil:
				t.Fatalf("Dial: %v", err)
			default:
				if _, err := f.ReadDir("Photos"); err != nil {
					t.Fatalf("ReadDir: %v", err)
				}
			}
			if got := slices.Contains(rec.seen(), other); got != tc.wantOther {
				t.Errorf("request to %s = %v, want %v (hosts %q)", other, got, tc.wantOther, rec.seen())
			}
		})
	}
}

// manyKids returns a root with n small items.
func manyKids(n int) *upnptest.Node {
	root := &upnptest.Node{}
	for i := range n {
		root.Children = append(root.Children, &upnptest.Node{ID: fmt.Sprintf("k%04d", i), Title: fmt.Sprintf("t%04d", i), Content: []byte("x")})
	}
	return root
}

// TestMaxListingSize lists a container of fat objects on a server that pages
// for ever. The count limit is far away; the byte limit must stop it.
func TestMaxListingSize(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		opts    []fs.OpenOption
		wantErr bool
	}{
		{"default", nil, false},
		{"small", []fs.OpenOption{WithMaxListingSize(10 << 10)}, true},
		{"large enough", []fs.OpenOption{WithMaxListingSize(1 << 20)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := manyKids(50)
			for _, c := range root.Children {
				c.Title += strings.Repeat("x", 1000)
			}
			s := newServer(t, root)
			s.PageCap, s.ZeroTotal = 5, true
			f := dialT(t, s, tc.opts...)
			ents, err := f.ReadDir(".")
			if !tc.wantErr {
				if err != nil || len(ents) != 50 {
					t.Fatalf("ReadDir = %d entries, %v", len(ents), err)
				}
				return
			}
			if !errors.Is(err, ErrLimit) {
				t.Fatalf("ReadDir error = %v, want one matching ErrLimit", err)
			}
			if n := s.Browses(); n >= 10 {
				t.Errorf("%d Browse calls; the listing should stop near the limit", n)
			}
		})
	}
}

// TestMaxListingSizeMinimalItems lists items whose DIDL text is tiny but
// whose objects are not: 20000 bare items are about 340 KB of Result, a few
// MiB of heap.
func TestMaxListingSizeMinimalItems(t *testing.T) {
	t.Parallel()
	var doc strings.Builder
	doc.WriteString(`<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/">`)
	for i := range 20000 {
		fmt.Fprintf(&doc, `<item id="%d"/>`, i)
	}
	doc.WriteString("</DIDL-Lite>")
	s := newServer(t, &upnptest.Node{})
	s.RawResult, s.ZeroTotal = doc.String(), true
	f := dialT(t, s, WithMaxListingSize(1<<20), WithPageSize(5000))
	_, err := f.ReadDir(".")
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("ReadDir error = %v, want one matching ErrLimit", err)
	}
}

// TestListingKeepsOneResource checks that a cached entry keeps only the
// resource it reads, however many the server listed.
func TestListingKeepsOneResource(t *testing.T) {
	t.Parallel()
	root := &upnptest.Node{Children: []*upnptest.Node{{
		ID: "it", Title: "song", Content: []byte("x"),
	}}}
	s := newServer(t, root)
	s.Lock()
	root.Children[0].RawRes = strings.Repeat(`<res protocolInfo="http-get:*:audio/mpeg:*">`+s.URL+`/media/1.mp3</res>`, 32)
	s.Unlock()
	f := dialT(t, s)
	if _, err := f.ReadDir("."); err != nil {
		t.Fatal(err)
	}
	l, _, ok := f.c.cache.get(f.rootID)
	if !ok || len(l.entries) != 1 {
		t.Fatalf("listing cached = %v", ok)
	}
	if n := len(l.entries[0].obj.Res); n != 1 {
		t.Errorf("entry keeps %d resources, want 1", n)
	}
	fi, err := f.Stat("song.mp3")
	if err != nil {
		t.Fatal(err)
	}
	if it, _ := ItemOf(fi); it.ProtocolInfo == "" || it.URL == "" {
		t.Errorf("Item lost its resource: %+v", it)
	}
}

// TestMaxListingSizeOption checks the option's validation and default.
func TestMaxListingSizeOption(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		in      int64
		want    int64
		wantErr bool
	}{
		{"default", 0, DefaultMaxListingSize, false},
		{"set", 1, 1, false},
		{"negative", -1, 0, true},
		{"too large", maxMaxListingSize + 1, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := Options{MaxListingSize: tc.in}
			r, err := o.resolved()
			if (err != nil) != tc.wantErr || err != nil && !errors.Is(err, gofs.ErrInvalid) {
				t.Fatalf("resolved error = %v, want error %v", err, tc.wantErr)
			}
			if err == nil && r.MaxListingSize != tc.want {
				t.Errorf("MaxListingSize = %d, want %d", r.MaxListingSize, tc.want)
			}
		})
	}
}

// TestCacheByteBudget puts listings into a cache that keeps 200 bytes.
func TestCacheByteBudget(t *testing.T) {
	t.Parallel()
	c := newListingCache(1000, 100) // budget 2 x 100 estimated bytes
	if c.maxEntries != 2000 {
		t.Errorf("entry cap = %d, want twice the children limit", c.maxEntries)
	}
	put := func(id string, n int64) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.putLocked(id, &listing{bytes: n})
		if c.bytes > c.maxBytes {
			t.Errorf("after %s: %d bytes cached, budget %d", id, c.bytes, c.maxBytes)
		}
	}
	has := func(id string) bool { _, _, ok := c.get(id); return ok }
	put("a", 80)
	put("b", 80)
	put("c", 80) // evicts a, the least recently used
	if has("a") || !has("b") || !has("c") {
		t.Errorf("after c: a=%v b=%v c=%v, want only b and c", has("a"), has("b"), has("c"))
	}
	put("d", 150) // needs both b and c out
	if has("b") || has("c") || !has("d") {
		t.Errorf("after d: b=%v c=%v d=%v, want only d", has("b"), has("c"), has("d"))
	}
	put("e", 300) // over the budget on its own: not cached, nothing evicted
	if has("e") || !has("d") {
		t.Errorf("after e: e=%v d=%v, want only d", has("e"), has("d"))
	}
	put("d", 10) // replacing a listing releases its bytes
	if c.bytes != 10 {
		t.Errorf("bytes = %d after replacing d, want 10", c.bytes)
	}
}

// TestListTimeout runs a server that answers every page in time and never
// says where the list ends. The listing must stop at ListTimeout, not after
// all the pages.
func TestListTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const (
			limit = time.Minute
			delay = 10 * time.Second
		)
		s, f := dialMem(t, manyKids(100), WithListTimeout(limit))
		s.Lock()
		s.PageCap, s.ZeroTotal, s.Delay = 1, true, delay
		s.Unlock()
		start := time.Now()
		_, err := f.ReadDir(".")
		took := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ReadDir error = %v, want one matching context.DeadlineExceeded", err)
		}
		if msg := err.Error(); !strings.Contains(msg, `"0"`) || !strings.Contains(msg, limit.String()) {
			t.Errorf("error %q names neither the container nor the limit", msg)
		}
		if took < limit || took > limit+delay {
			t.Errorf("listing took %v, want about %v", took, limit)
		}
		if n := s.Browses(); n > int64(limit/delay)+1 {
			t.Errorf("%d Browse calls, want at most %d", n, limit/delay+1)
		}
	})
}

// TestListTimeoutOption checks the option's validation and default.
func TestListTimeoutOption(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		in      time.Duration
		want    time.Duration
		wantErr bool
	}{
		{"default", 0, DefaultListTimeout, false},
		{"set", time.Second, time.Second, false},
		{"negative", -1, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := Options{ListTimeout: tc.in}
			r, err := o.resolved()
			if (err != nil) != tc.wantErr || err != nil && !errors.Is(err, gofs.ErrInvalid) {
				t.Fatalf("resolved error = %v, want error %v", err, tc.wantErr)
			}
			if err == nil && r.ListTimeout != tc.want {
				t.Errorf("ListTimeout = %v, want %v", r.ListTimeout, tc.want)
			}
		})
	}
}

// TestSecondContentDirectory checks that a refused first ContentDirectory
// service does not hide a usable second one.
func TestSecondContentDirectory(t *testing.T) {
	t.Parallel()
	const other = "other.test:80"
	ln := memnet.NewListener()
	s := upnptest.NewOn(library(), ln)
	t.Cleanup(s.Close)
	s.FirstControl = "http://" + other + "/ctl/ContentDir"
	rec := &hostRecorder{next: ln.Transport()}
	f, err := Dial(t.Context(), s.DescURL(), WithTransport(rec))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.ReadDir("Photos"); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(rec.seen(), other) {
		t.Errorf("a request went to %s: %q", other, rec.seen())
	}
}

// TestDialErrors checks the text and the chain of the errors Dial gives when
// the description cannot be used.
func TestDialErrors(t *testing.T) {
	t.Parallel()
	t.Run("host policy", func(t *testing.T) {
		t.Parallel()
		ln := memnet.NewListener()
		s := upnptest.NewOn(library(), ln)
		t.Cleanup(s.Close)
		s.ControlPath = "http://other.test:80/ctl/ContentDir"
		_, err := Dial(t.Context(), s.DescURL(), WithTransport(ln.Transport()))
		if !errors.Is(err, ErrHostPolicy) {
			t.Fatalf("Dial error = %v, want one matching ErrHostPolicy", err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "control URL") || !strings.Contains(msg, "WithCrossHost") || strings.Count(msg, "upnp:") != 1 {
			t.Errorf("error %q should name the control URL and WithCrossHost, with one upnp: prefix", msg)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		t.Parallel()
		ln := memnet.NewListener()
		s := upnptest.NewOn(library(), ln)
		t.Cleanup(s.Close)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := Dial(ctx, s.DescURL(), WithTransport(ln.Transport()))
		if !errors.Is(err, context.Canceled) || !strings.HasPrefix(err.Error(), "upnp: ") {
			t.Errorf("Dial error = %v, want a upnp: error matching context.Canceled", err)
		}
	})
}

// TestDialZonedHost dials a link-local IPv6 host with a zone, as discovery
// reports one. The transport ignores the address, so no network is needed.
func TestDialZonedHost(t *testing.T) {
	t.Parallel()
	ln := memnet.NewListener()
	s := upnptest.NewOn(library(), ln)
	t.Cleanup(s.Close)
	s.ControlPath = "http://[fe80::1%25eth0]:80/ctl/ContentDir" // the same host, written absolutely
	rec := &hostRecorder{next: ln.Transport()}
	f, err := Dial(t.Context(), "upnp://[fe80::1%25eth0]:80/Music?desc=/rootDesc.xml", WithTransport(rec))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.ReadDir("Artist"); err != nil {
		t.Fatal(err)
	}
	for _, h := range rec.seen() {
		if h != "[fe80::1%eth0]:80" {
			t.Errorf("request to host %q", h)
		}
	}
}

// heapNow returns the live heap after a collection.
func heapNow() int64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc) //nolint:gosec // a heap size fits an int64
}

// TestEntryChargeTracksHeap builds the entries of a listing the way
// fetchListing does, from items made to cost more than their text, and checks
// that the retained heap stays within twice the bytes the entries are charged
// and that the charge is not more than three times the heap.
func TestEntryChargeTracksHeap(t *testing.T) {
	// Not parallel: it measures the process heap.
	art := strings.Repeat("é", 2048) // 4096 bytes, three times that escaped
	for _, tc := range []struct {
		name string
		n    int
		item func(i int) string
	}{
		{"escaped album art", 800, func(i int) string {
			return fmt.Sprintf(`<item id="%d" parentID="0"><dc:title>Track %d</dc:title><upnp:class>object.item.audioItem.musicTrack</upnp:class><upnp:albumArtURI>/art/%s</upnp:albumArtURI><res protocolInfo="http-get:*:audio/mpeg:*" size="9">/media/%d.mp3?x=%s</res></item>`, i, i, art[:4000], i, strings.Repeat("y", 100))
		}},
		{"padded text", 200, func(i int) string {
			pad := strings.Repeat(" ", 4000)
			return fmt.Sprintf(`<item id="%d" parentID="0"><dc:title>%sTrack %d%s</dc:title><upnp:class>%sobject.item.audioItem.musicTrack%s</upnp:class><upnp:artist>%sA%s</upnp:artist><dc:k>%sv%s</dc:k><res protocolInfo="http-get:*:audio/mpeg:*" size="9">%s/media/%d.mp3%s</res></item>`, i, pad, i, pad, pad, pad, pad, pad, pad, pad, pad, i, pad)
		}},
		{"padded protocolInfo", 100, func(i int) string {
			return fmt.Sprintf(`<item id="%d" parentID="0"><dc:title>Track %d</dc:title><upnp:class>object.item.audioItem.musicTrack</upnp:class><res protocolInfo="%shttp-get:*:audio/mpeg:*" size="9">/media/%d.mp3</res></item>`, i, i, strings.Repeat(" ", 60000), i)
		}},
		{"plain", 800, func(i int) string {
			return fmt.Sprintf(`<item id="%d" parentID="0"><dc:title>Track %d</dc:title><upnp:class>object.item.audioItem.musicTrack</upnp:class><res protocolInfo="http-get:*:audio/mpeg:*" size="9">/media/%d.mp3</res></item>`, i, i, i)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString(`<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">`)
			for i := range tc.n {
				b.WriteString(tc.item(i))
			}
			b.WriteString("</DIDL-Lite>")
			doc := []byte(b.String())
			c := &core{dev: &desc.Device{UDN: "uuid:x"}, desc: &url.URL{Scheme: "http", Host: "h:80"}}

			before := heapNow()
			var entries []*fileInfo
			if err := didl.Decode(doc, didl.Limits{MaxObjects: tc.n}, func(o *didl.Object) error {
				entries = append(entries, c.newInfo(o))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			assignNames(entries)
			after := heapNow()
			runtime.KeepAlive(entries)
			runtime.KeepAlive(doc)
			kept, charged := after-before, int64(0)
			for _, e := range entries {
				charged += int64(e.retained())
			}
			t.Logf("%d entries: %d charged, %d kept", len(entries), charged, kept)
			if kept > 2*charged {
				t.Errorf("kept %d bytes, more than twice the %d charged", kept, charged)
			}
			if charged > 3*kept {
				t.Errorf("charged %d bytes, more than three times the %d kept", charged, kept)
			}
		})
	}
}

// TestEntryChargeLimit lists items whose album art grows when escaped: the
// DIDL text passes MaxListingSize, the entries built from it do not.
func TestEntryChargeLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		limit   int64
		wantErr bool
	}{
		{"default", 0, false},
		{"entries over", 2 << 20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := manyKids(200)
			for _, c := range root.Children {
				c.AlbumArtURI = "/art/" + strings.Repeat("é", 1990)
			}
			s := newServer(t, root)
			f := dialT(t, s, WithMaxListingSize(tc.limit))
			ents, err := f.ReadDir(".")
			if tc.wantErr != errors.Is(err, ErrLimit) {
				t.Fatalf("ReadDir = %d entries, %v; want ErrLimit %v", len(ents), err, tc.wantErr)
			}
			if err != nil && s.Browses() == 0 {
				t.Error("no Browse call was made")
			}
		})
	}
}

// TestListingHeapPaddedResources lists several containers of items whose
// protocolInfo is mostly spaces, and checks that the heap the cache keeps is
// close to what it says it holds.
func TestListingHeapPaddedResources(t *testing.T) {
	// Not parallel: it measures the process heap.
	pad := strings.Repeat(" ", 60000)
	root := &upnptest.Node{}
	for d := range 10 {
		dir := &upnptest.Node{ID: fmt.Sprintf("d%d", d), Title: fmt.Sprintf("dir%d", d), Container: true}
		for i := range 50 {
			dir.Children = append(dir.Children, &upnptest.Node{ID: fmt.Sprintf("d%di%d", d, i), Title: fmt.Sprintf("t%d", i), Content: []byte("x"),
				RawRes: `<res protocolInfo="` + pad + `http-get:*:audio/mpeg:*" size="1">/media/x.mp3</res>`})
		}
		root.Children = append(root.Children, dir)
	}
	s := newServer(t, root)
	f := dialT(t, s, WithPageSize(60))
	before := heapNow()
	for d := range 10 {
		if _, err := f.ReadDir(fmt.Sprintf("dir%d", d)); err != nil {
			t.Fatal(err)
		}
	}
	after := heapNow()
	f.c.cache.mu.Lock()
	cached := f.c.cache.bytes
	f.c.cache.mu.Unlock()
	t.Logf("cache charged %d bytes, heap grew %d", cached, after-before)
	if grown := after - before; grown > 2*cached {
		t.Errorf("heap grew %d bytes, more than twice the %d the cache is charged", grown, cached)
	}
}

// dripServer starts a bubble server that pages n children one at a time, ten
// seconds a page.
func dripServer(t *testing.T, n int) (*upnptest.Server, *FS) {
	t.Helper()
	s, f := dialMem(t, manyKids(n))
	s.Lock()
	s.PageCap, s.ZeroTotal, s.Delay = 1, true, 10*time.Second
	s.Unlock()
	return s, f
}

func openFlights(f *FS) int {
	f.c.cache.mu.Lock()
	defer f.c.cache.mu.Unlock()
	return len(f.c.cache.flights)
}

// TestAbandonedListingStops checks that a listing nobody waits for any more
// stops, and that the next caller gets a fresh one.
func TestAbandonedListingStops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, f := dripServer(t, 20)
		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 1)
		go func() { _, err := f.ReadDirContext(ctx, "."); errc <- err }()
		time.Sleep(25 * time.Second)
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled ReadDir error = %v", err)
		}
		synctest.Wait()
		if n := openFlights(f); n != 0 {
			t.Errorf("%d listings in flight after the only waiter left", n)
		}
		stopped := s.Browses()
		time.Sleep(time.Minute)
		if got := s.Browses(); got != stopped {
			t.Errorf("Browse calls went from %d to %d after the listing was abandoned", stopped, got)
		}
		if _, _, ok := f.c.cache.get("0"); ok {
			t.Error("an abandoned listing was cached")
		}
		ents, err := f.ReadDir(".")
		if err != nil || len(ents) != 20 {
			t.Fatalf("ReadDir after abandonment = %d entries, %v", len(ents), err)
		}
	})
}

// TestListingSharedWaiterStays checks that one waiter leaving does not stop
// a listing another one waits for.
func TestListingSharedWaiterStays(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, f := dripServer(t, 20)
		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 1)
		go func() { _, err := f.ReadDirContext(ctx, "."); errc <- err }()
		type result struct {
			n   int
			err error
		}
		resc := make(chan result, 1)
		go func() { ents, err := f.ReadDir("."); resc <- result{len(ents), err} }()
		time.Sleep(25 * time.Second)
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled ReadDir error = %v", err)
		}
		r := <-resc
		if r.err != nil || r.n != 20 {
			t.Fatalf("the other ReadDir = %d entries, %v", r.n, r.err)
		}
		if n := s.Browses(); n > 21 {
			t.Errorf("%d Browse calls, want one listing of 21", n)
		}
	})
}

// TestStatConcurrentTTL stats a nested path from many goroutines with a
// listing TTL that has always run out, so every lookup revalidates the
// cached listing and touches it while others read its age. Run with -race.
func TestStatConcurrentTTL(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s, WithListingTTL(time.Nanosecond))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if _, err := f.Stat(album + "/Intro.mp3"); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}
