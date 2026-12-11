package upnp

import (
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/memnet"
	"github.com/BeatGlow/fs/upnp/internal/upnptest"
)

// endlessBody is a response body that never ends and counts what is read.
type endlessBody struct{ n *atomic.Int64 }

func (b endlessBody) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	b.n.Add(int64(len(p)))
	return len(p), nil
}

func (endlessBody) Close() error { return nil }

// browseHijack answers every Browse call with an endless body and passes
// everything else to next.
type browseHijack struct {
	next http.RoundTripper
	read atomic.Int64
}

func (h *browseHijack) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.Contains(r.Header.Get("Soapaction"), "#Browse") {
		return h.next.RoundTrip(r)
	}
	if r.Body != nil {
		_ = r.Body.Close()
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": {`text/xml; charset="utf-8"`}},
		Body:       endlessBody{n: &h.read},
		Request:    r,
	}, nil
}

// TestHugeBrowseResponse checks that a Browse response past the byte caps
// fails with ErrLimit, and that a response that never ends is not read much
// past the cap.
func TestHugeBrowseResponse(t *testing.T) {
	t.Parallel()
	t.Run("big DIDL-Lite", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, library())
		// Under DefaultMaxResponseSize once escaped, over DefaultMaxDIDLSize.
		s.Lock()
		s.RawResult = `<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/">` +
			"<!--" + strings.Repeat("a", DefaultMaxDIDLSize+1<<20) + "--></DIDL-Lite>"
		s.Unlock()
		f := dialT(t, s)
		if _, err := f.ReadDir("Photos"); !errors.Is(err, ErrLimit) {
			t.Errorf("ReadDir with a DIDL-Lite over MaxDIDLSize = %v, want ErrLimit", err)
		}
	})
	t.Run("big envelope", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, library())
		s.Lock()
		s.RawResult = strings.Repeat("a", DefaultMaxResponseSize+1)
		s.Unlock()
		f := dialT(t, s)
		if _, err := f.ReadDir("Photos"); !errors.Is(err, ErrLimit) {
			t.Errorf("ReadDir with a response over MaxResponseSize = %v, want ErrLimit", err)
		}
	})
	t.Run("endless", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, library())
		hj := &browseHijack{next: http.DefaultTransport}
		f := dialT(t, s, WithTransport(hj))
		_, err := f.ReadDir("Photos")
		if !errors.Is(err, ErrLimit) {
			t.Fatalf("ReadDir of an endless response = %v, want ErrLimit", err)
		}
		// Reads are buffered, so allow slack, but not unbounded reading.
		if got := hj.read.Load(); got > 2*DefaultMaxResponseSize {
			t.Errorf("read %d bytes of an endless response, cap is %d", got, DefaultMaxResponseSize)
		}
	})
}

// TestSlowMediaBody checks that a media body that stalls fails with the
// documented stall error, or with the caller's context error, and that
// nothing keeps running afterwards (the synctest bubble waits for every
// goroutine).
func TestSlowMediaBody(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		timeout time.Duration // context timeout; 0 for none
		wantErr error
	}{
		{"stall timeout", 0, httpx.ErrStalled},
		{"context deadline", 2 * time.Second, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				root := &upnptest.Node{Children: []*upnptest.Node{
					{Title: "slow", Content: content(4000, 1)},
				}}
				s, f := dialMem(t, root, WithTimeouts(0, 0, 5*time.Second))
				s.Lock()
				s.MediaStall = time.Hour
				s.Unlock()
				ctx := t.Context()
				if tc.timeout > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.timeout)
					defer cancel()
				}
				start := time.Now()
				got, err := f.ReadFileContext(ctx, "slow.mp3")
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ReadFile of a stalled body = %v (%d bytes), want %v", err, len(got), tc.wantErr)
				}
				if d := time.Since(start); d >= time.Hour {
					t.Errorf("returned after %v, the server's stall", d)
				}
				if err := f.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
			})
		})
	}
}

// TestCrossHostRedirect checks a media URL on the device's host that
// redirects to another host: refused by default, followed with
// AllowCrossHost, and never sent to the other host in the first case.
func TestCrossHostRedirect(t *testing.T) {
	t.Parallel()
	body := content(2000, 9)
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	}))
	t.Cleanup(target.Close)
	_, port, err := net.SplitHostPort(target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Same server, other name for the same address: another host to the policy.
	elsewhere := "http://localhost:" + port + "/m.mp3"
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere, http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	root := &upnptest.Node{Children: []*upnptest.Node{
		{Title: "r", RawRes: sizedRes(redirector.URL+"/r.mp3", len(body)), Content: body},
	}}
	s := newServer(t, root)

	t.Run("refused", func(t *testing.T) {
		before := hits.Load()
		f := dialT(t, s)
		_, err := f.ReadFile("r.mp3")
		if !errors.Is(err, ErrHostPolicy) || !errors.Is(err, httpx.ErrRedirect) {
			t.Errorf("ReadFile through a cross-host redirect = %v, want a refused redirect matching ErrHostPolicy", err)
		}
		if hits.Load() != before {
			t.Error("the redirect target was contacted")
		}
	})
	t.Run("allowed", func(t *testing.T) {
		f := dialT(t, s, WithCrossHost())
		got, err := f.ReadFile("r.mp3")
		if err != nil {
			t.Fatalf("ReadFile with WithCrossHost: %v", err)
		}
		if string(got) != string(body) {
			t.Errorf("read %d bytes through the redirect, want %d", len(got), len(body))
		}
		if hits.Load() == 0 {
			t.Error("the redirect target was not contacted")
		}
	})
}

// TestMemoryBackedServer serves an in-memory tree through the fake server and
// runs fstest.TestFS over the client.
func TestMemoryBackedServer(t *testing.T) {
	t.Parallel()
	files := map[string][]byte{
		"Artist/Album/01 One.mp3":   content(3000, 1),
		"Artist/Album/02 Two.mp3":   content(1, 2),
		"Artist/Album/empty.mp3":    {},
		"Artist/Single/Only.flac":   content(700, 3),
		"Compilations/Various.mp3":  content(500, 4),
		"Compilations/Deep/X/y.mp3": content(64, 5),
	}
	mem := fs.NewMemory(files)
	root, err := upnptest.FromFS(mem)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t, root)
	f := dialT(t, s, WithPageSize(3))
	var names []string
	for name, want := range files {
		names = append(names, name)
		got, err := f.ReadFile(name)
		if err != nil {
			t.Errorf("ReadFile(%q): %v", name, err)
			continue
		}
		if string(got) != string(want) {
			t.Errorf("ReadFile(%q) = %d bytes, want %d", name, len(got), len(want))
		}
	}
	if err := fstest.TestFS(f, names...); err != nil {
		t.Fatal(err)
	}
}

// ipv6Loopback returns a listener on [::1], or skips the test.
func ipv6Loopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	return ln
}

// TestIPv6Literal dials a server by an IPv6 literal, as a description URL and
// as a upnp:// URL, and applies the host policy to IPv6 media URLs.
func TestIPv6Literal(t *testing.T) {
	t.Parallel()
	ln := ipv6Loopback(t)
	root := library()
	s := upnptest.NewOn(root, ln)
	t.Cleanup(s.Close)
	if !strings.HasPrefix(s.DescURL(), "http://[::1]:") {
		t.Fatalf("DescURL = %q", s.DescURL())
	}
	port := ln.Addr().(*net.TCPAddr).Port

	t.Run("desc URL", func(t *testing.T) {
		t.Parallel()
		f := dialT(t, s)
		got, err := f.ReadFile(album + "/01 First.mp3")
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(content(3000, 1)) {
			t.Error("content differs")
		}
	})
	t.Run("upnp URL", func(t *testing.T) {
		t.Parallel()
		u := "upnp://[::1]:" + strconv.Itoa(port) + "/" + album + "?desc=/rootDesc.xml"
		f, err := fs.Open(t.Context(), u)
		if err != nil {
			t.Fatalf("Open(%q): %v", u, err)
		}
		t.Cleanup(func() { _ = f.(io.Closer).Close() })
		ents, err := gofs.ReadDir(f, ".")
		if err != nil || len(ents) == 0 {
			t.Errorf("ReadDir = %d entries, %v", len(ents), err)
		}
	})
	t.Run("host policy", func(t *testing.T) {
		t.Parallel()
		ln := ipv6Loopback(t)
		root := &upnptest.Node{Children: []*upnptest.Node{
			{Title: "same", ResURL: "http://[::1]:1/media/same.mp3", ResPath: "/media/same.mp3", Content: []byte("x")},
			{Title: "other", ResURL: "http://[::2]:1/x.mp3", Content: []byte("x")},
			{Title: "v4", ResURL: "http://127.0.0.1:1/x.mp3", Content: []byte("x")},
		}}
		s := upnptest.NewOn(root, ln)
		t.Cleanup(s.Close)
		f := dialT(t, s)
		for _, name := range []string{"other.mp3", "v4.mp3"} {
			if _, err := f.ReadFile(name); !errors.Is(err, ErrHostPolicy) {
				t.Errorf("ReadFile(%q) = %v, want ErrHostPolicy", name, err)
			}
		}
		fi, err := f.Stat("same.mp3")
		if err != nil {
			t.Fatalf("Stat of a URL on the device's own IPv6 host: %v", err)
		}
		if it, _ := ItemOf(fi); it == nil || it.URL != "http://[::1]:1/media/same.mp3" {
			t.Errorf("Item = %+v", it)
		}
	})
}

// TestMediaURLZones checks the host policy on media URLs that carry an IPv6
// zone. The zone is part of the host: the same zone matches, another zone, no
// zone and a different spelling of the address do not. A memory listener
// stands in for the link-local network, so no real interface is needed.
func TestMediaURLZones(t *testing.T) {
	t.Parallel()
	const desc = "upnp://[fe80::1%25eth0]:80/?desc=/rootDesc.xml"
	for _, tc := range []struct {
		name    string
		res     string
		opts    []fs.OpenOption
		wantErr error
	}{
		{"same zone", "http://[fe80::1%25eth0]:80/media/t.mp3", nil, nil},
		{"same zone, other port", "http://[fe80::1%25eth0]:8080/media/t.mp3", nil, nil},
		{"same zone, other case", "http://[FE80::1%25eth0]:80/media/t.mp3", nil, nil},
		{"other zone", "http://[fe80::1%25eth1]:80/media/t.mp3", nil, ErrHostPolicy},
		{"no zone", "http://[fe80::1]:80/media/t.mp3", nil, ErrHostPolicy},
		{"other address, same zone", "http://[fe80::2%25eth0]:80/media/t.mp3", nil, ErrHostPolicy},
		{"other zone, cross host allowed", "http://[fe80::1%25eth1]:80/media/t.mp3", []fs.OpenOption{WithCrossHost()}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ln := memnet.NewListener()
			root := &upnptest.Node{Children: []*upnptest.Node{
				{Title: "t", ResPath: "/media/t.mp3", ResURL: tc.res, Content: content(100, 1)},
			}}
			s := upnptest.NewOn(root, ln)
			t.Cleanup(s.Close)
			s.ControlPath = "http://[fe80::1%25eth0]:80/ctl/ContentDir"
			opts := append([]fs.OpenOption{WithTransport(ln.Transport())}, tc.opts...)
			f, err := Dial(t.Context(), desc, opts...)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			t.Cleanup(func() { _ = f.Close() })
			got, err := f.ReadFile("t.mp3")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("ReadFile = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || len(got) != 100 {
				t.Errorf("ReadFile = %d bytes, %v", len(got), err)
			}
		})
	}
}

// TestSameHostRedirect checks that a media redirect to the description's
// host on another port is followed: the host policy allows any port, though
// that is another origin.
func TestSameHostRedirect(t *testing.T) {
	t.Parallel()
	body := content(2000, 7)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/m.mp3", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)
	root := &upnptest.Node{Children: []*upnptest.Node{
		{Title: "r", RawRes: sizedRes(redirector.URL+"/r.mp3", len(body)), Content: body},
	}}
	f := dialT(t, newServer(t, root))
	got, err := f.ReadFile("r.mp3")
	if err != nil || string(got) != string(body) {
		t.Fatalf("ReadFile through a same-host redirect = %d bytes, %v; want %d bytes", len(got), err, len(body))
	}
}
