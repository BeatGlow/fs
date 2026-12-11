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
