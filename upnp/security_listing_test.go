package upnp

import (
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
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
