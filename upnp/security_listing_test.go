package upnp

import (
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx/memnet"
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
	c := newListingCache(1000, 100) // budget 2 x 100 bytes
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
