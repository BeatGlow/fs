package httpx

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
)

var rangeData = func() []byte {
	b := make([]byte, 1000)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}()

var rangeMod = time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

func rangeServer(t *testing.T, h http.HandlerFunc) (*RangeReader, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL + "/file")
	return NewRangeReader(newTestClient(t, Config{}), u, int64(len(rangeData)), Validator{ETag: `"v1"`}), srv
}

func serveContent(etag string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", etag)
		http.ServeContent(w, r, "f", rangeMod, bytes.NewReader(rangeData))
	}
}

func TestRangeReaderReadAt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		off     int64
		n       int
		want    []byte
		wantErr error
	}{
		{"start", 0, 10, rangeData[:10], nil},
		{"middle", 500, 100, rangeData[500:600], nil},
		{"last byte", 999, 1, rangeData[999:], nil},
		{"exactly to end", 900, 100, rangeData[900:], nil},
		{"past end partial", 990, 50, rangeData[990:], io.EOF},
		{"at end", 1000, 10, nil, io.EOF},
		{"beyond end", 5000, 10, nil, io.EOF},
		{"empty", 3, 0, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, _ := rangeServer(t, serveContent(`"v1"`))
			p := make([]byte, tc.n)
			n, err := r.ReadAt(p, tc.off)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if !bytes.Equal(p[:n], tc.want) {
				t.Errorf("got %q, want %q", p[:n], tc.want)
			}
		})
	}
}

func TestRangeReaderNegativeOffset(t *testing.T) {
	t.Parallel()
	r, _ := rangeServer(t, serveContent(`"v1"`))
	if _, err := r.ReadAt(make([]byte, 1), -1); err == nil {
		t.Error("want error")
	}
}

func TestRangeReaderHeaders(t *testing.T) {
	t.Parallel()
	var got http.Header
	var mu sync.Mutex
	r, _ := rangeServer(t, func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		got = req.Header.Clone()
		mu.Unlock()
		serveContent(`"v1"`)(w, req)
	})
	if _, err := r.ReadAt(make([]byte, 10), 20); err != nil {
		t.Fatal(err)
	}
	if got.Get("Range") != "bytes=20-29" || got.Get("If-Range") != `"v1"` || got.Get("Accept-Encoding") != "identity" {
		t.Errorf("headers = %v", got)
	}
}

func TestRangeReaderValidators(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		v     Validator
		ifRng string
	}{
		{"strong etag", Validator{ETag: `"v1"`}, `"v1"`},
		{"unquoted etag", Validator{ETag: `v1`}, `"v1"`},
		{"weak etag falls back to date", Validator{ETag: `"v1"`, Weak: true, LastModified: rangeMod}, rangeMod.Format(http.TimeFormat)},
		{"date only", Validator{LastModified: rangeMod}, rangeMod.Format(http.TimeFormat)},
		{"none", Validator{}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				got.Store(req.Header.Get("If-Range"))
				w.Header().Set("ETag", `"v1"`)
				http.ServeContent(w, req, "f", rangeMod, bytes.NewReader(rangeData))
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			r := NewRangeReader(newTestClient(t, Config{}), u, -1, tc.v)
			if _, err := r.ReadAt(make([]byte, 5), 0); err != nil {
				t.Fatal(err)
			}
			if v, _ := got.Load().(string); v != tc.ifRng {
				t.Errorf("If-Range = %q, want %q", v, tc.ifRng)
			}
		})
	}
}

func TestRangeReaderChanged(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		h    http.HandlerFunc
		v    Validator
		size int64
	}{
		{"new etag via If-Range", serveContent(`"v2"`), Validator{ETag: `"v1"`}, 1000},
		{"206 with other etag", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("ETag", `"v2"`)
			w.Header().Set("Content-Range", "bytes 0-4/1000")
			w.WriteHeader(206)
			_, _ = w.Write(rangeData[:5])
		}, Validator{ETag: `"v1"`}, 1000},
		{"206 with other last-modified", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Last-Modified", rangeMod.Add(time.Hour).Format(http.TimeFormat))
			w.Header().Set("Content-Range", "bytes 0-4/1000")
			w.WriteHeader(206)
			_, _ = w.Write(rangeData[:5])
		}, Validator{LastModified: rangeMod}, 1000},
		{"206 with other length", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Range", "bytes 0-4/2000")
			w.WriteHeader(206)
			_, _ = w.Write(rangeData[:5])
		}, Validator{}, 1000},
		{"200 with other length", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(rangeData[:500])
		}, Validator{}, 1000},
		{"412", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(412) }, Validator{ETag: `"v1"`}, 1000},
		{"416 with other length", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Range", "bytes */500")
			w.WriteHeader(416)
		}, Validator{}, 1000},
		{"416 without info, size known", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(416) }, Validator{}, 1000},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(tc.h)
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			r := NewRangeReader(newTestClient(t, Config{}), u, tc.size, tc.v)
			if _, err := r.ReadAt(make([]byte, 5), 0); !errors.Is(err, ErrChanged) {
				t.Errorf("err = %v, want ErrChanged", err)
			}
		})
	}
}

func TestRangeReaderBadContentRange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, cr string
		body     int
	}{
		{"wrong start", "bytes 1-5/1000", 5},
		{"malformed", "bytes zero-four/1000", 5},
		{"missing", "", 5},
		{"unsatisfied form", "bytes */1000", 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.cr != "" {
					w.Header().Set("Content-Range", tc.cr)
				}
				w.WriteHeader(206)
				_, _ = w.Write(rangeData[:tc.body])
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			r := NewRangeReader(newTestClient(t, Config{}), u, -1, Validator{})
			if _, err := r.ReadAt(make([]byte, 5), 0); !errors.Is(err, ErrBadRange) {
				t.Errorf("err = %v, want ErrBadRange", err)
			}
		})
	}
}

// TestRangeReaderContainingRange checks a 206 whose range contains the one
// asked for, as MiniDLNA sends: the bytes at the offset are read, and a range
// that does not contain the offset, or starts too far before it, is refused.
func TestRangeReaderContainingRange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		first   int64
		last    int64
		off     int64
		wantErr error // nil: p holds rangeData[off:off+5]
	}{
		{name: "longer from the offset", first: 0, last: 9, off: 0},
		{name: "starts before the offset", first: 0, last: 9, off: 3},
		{name: "ends before the offset", first: 0, last: 9, off: 20, wantErr: ErrBadRange},
		{name: "starts after the offset", first: 5, last: 20, off: 3, wantErr: ErrBadRange},
		{name: "starts too far before", first: 0, last: maxRangeDiscard + 20, off: maxRangeDiscard + 1, wantErr: ErrBadRange},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/*", tt.first, tt.last))
				w.WriteHeader(http.StatusPartialContent)
				if tt.last < int64(len(rangeData)) {
					_, _ = w.Write(rangeData[tt.first : tt.last+1])
				}
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			// Size unknown, so offsets past rangeData still reach the server.
			r := NewRangeReader(newTestClient(t, Config{}), u, -1, Validator{})
			p := make([]byte, 5)
			n, err := r.ReadAt(p, tt.off)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("ReadAt = %d, %v; want %v", n, err, tt.wantErr)
				}
				return
			}
			if err != nil || n != len(p) || !bytes.Equal(p, rangeData[tt.off:tt.off+5]) {
				t.Errorf("ReadAt = %d, %v, %q; want %q", n, err, p[:n], rangeData[tt.off:tt.off+5])
			}
		})
	}
}

func TestRangeReaderTruncatedBody(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-9/1000")
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(206)
		_, _ = w.Write(rangeData[:3])
		w.(http.Flusher).Flush()
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r := NewRangeReader(newTestClient(t, Config{}), u, -1, Validator{})
	n, err := r.ReadAt(make([]byte, 10), 0)
	if !errors.Is(err, io.ErrUnexpectedEOF) || n != 3 {
		t.Errorf("n=%d err=%v", n, err)
	}
}

func TestRangeReader200Fallback(t *testing.T) {
	t.Parallel()
	ignoring := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rangeData) }
	tests := []struct {
		name    string
		size    int64
		off     int64
		n       int
		want    []byte
		wantErr error
	}{
		{"offset zero", 1000, 0, 10, rangeData[:10], nil},
		{"small offset", 1000, 300, 10, rangeData[300:310], nil},
		{"short at end", 1000, 995, 10, rangeData[995:], io.EOF},
		{"unknown size short", -1, 995, 10, rangeData[995:], io.EOF},
		{"unknown size past end", -1, 1500, 10, nil, io.EOF},
		{"too far to skip", -1, maxRangeDiscard + 1, 10, nil, ErrRangeUnsupported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(ignoring))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			r := NewRangeReader(newTestClient(t, Config{}), u, tc.size, Validator{})
			p := make([]byte, tc.n)
			n, err := r.ReadAt(p, tc.off)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if !bytes.Equal(p[:n], tc.want) {
				t.Errorf("got %q, want %q", p[:n], tc.want)
			}
		})
	}
}

func TestRangeReader200Truncated(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write(rangeData[:100])
		w.(http.Flusher).Flush()
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r := NewRangeReader(newTestClient(t, Config{}), u, 1000, Validator{})
	if _, err := r.ReadAt(make([]byte, 500), 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("err = %v, want ErrUnexpectedEOF", err)
	}
}

func Test416(t *testing.T) {
	t.Parallel()
	h := func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "f", rangeMod, bytes.NewReader(rangeData))
	}
	tests := []struct {
		name string
		size int64
		off  int64
		want error
	}{
		{"unknown size at EOF", -1, 1000, io.EOF},
		{"unknown size beyond", -1, 4000, io.EOF},
		{"known size too big", 5000, 3000, ErrChanged},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(h))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			r := NewRangeReader(newTestClient(t, Config{}), u, tc.size, Validator{})
			if n, err := r.ReadAt(make([]byte, 10), tc.off); !errors.Is(err, tc.want) || n != 0 {
				t.Errorf("n=%d err=%v, want %v", n, err, tc.want)
			}
		})
	}
	// 416 with a Content-Range that puts the offset inside the file.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", "bytes */1000")
		w.WriteHeader(416)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r := NewRangeReader(newTestClient(t, Config{}), u, -1, Validator{})
	if _, err := r.ReadAt(make([]byte, 10), 5); !errors.Is(err, ErrBadRange) {
		t.Errorf("err = %v, want ErrBadRange", err)
	}
	r = NewRangeReader(newTestClient(t, Config{}), u, -1, Validator{})
	if _, err := r.ReadAt(make([]byte, 10), 1000); !errors.Is(err, io.EOF) {
		t.Errorf("err = %v, want EOF", err)
	}
}

func TestRangeReaderShortPartialsLoop(t *testing.T) {
	t.Parallel()
	// The server answers at most 4 bytes per request; ReadAt keeps asking.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var first, last int
		_, _ = fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &first, &last)
		last = min(last, first+3, len(rangeData)-1)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, last, len(rangeData)))
		w.WriteHeader(206)
		_, _ = w.Write(rangeData[first : last+1])
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r := NewRangeReader(newTestClient(t, Config{}), u, -1, Validator{})
	p := make([]byte, 10)
	n, err := r.ReadAt(p, 100)
	if err != nil || n != 10 || !bytes.Equal(p, rangeData[100:110]) || hits.Load() != 3 {
		t.Errorf("n=%d err=%v hits=%d", n, err, hits.Load())
	}
	// Reading up to the end reports EOF from the Content-Range total.
	hits.Store(0)
	n, err = r.ReadAt(make([]byte, 10), 995)
	if !errors.Is(err, io.EOF) || n != 5 {
		t.Errorf("n=%d err=%v", n, err)
	}
}

func TestRangeReaderErrorStatus(t *testing.T) {
	t.Parallel()
	for status, want := range map[int]error{404: nil, 500: nil} {
		_ = want
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		u, _ := url.Parse(srv.URL)
		r := NewRangeReader(newTestClient(t, Config{RetryTimeout: -1}), u, 10, Validator{})
		_, err := r.ReadAt(make([]byte, 1), 0)
		var he *Error
		if !errors.As(err, &he) || he.Status != status {
			t.Errorf("status %d: err = %v", status, err)
		}
		srv.Close()
	}
	// A transport failure comes back unchanged.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	u, _ := url.Parse(srv.URL)
	srv.Close()
	r := NewRangeReader(newTestClient(t, Config{RetryTimeout: -1}), u, 10, Validator{})
	if _, err := r.ReadAt(make([]byte, 1), 0); err == nil || strings.Contains(err.Error(), "ErrChanged") {
		t.Errorf("err = %v", err)
	}
}

func TestRangeReaderConcurrent(t *testing.T) {
	t.Parallel()
	r, _ := rangeServer(t, serveContent(`"v1"`))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			off := int64(i * 50)
			p := make([]byte, 50)
			if n, err := r.ReadAt(p, off); err != nil || !bytes.Equal(p[:n], rangeData[off:off+50]) {
				t.Errorf("off %d: n=%d err=%v", off, n, err)
			}
		}()
	}
	wg.Wait()
}

// TestRangeReaderShortReplyCap is the L3 regression: a server that answers one
// byte per request ends the read with ErrBadRange after a few requests.
func TestRangeReaderShortReplyCap(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var first, last int
		_, _ = fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &first, &last)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, first, len(rangeData)))
		w.WriteHeader(206)
		_, _ = w.Write(rangeData[first : first+1])
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r := NewRangeReader(newTestClient(t, Config{}), u, int64(len(rangeData)), Validator{})
	n, err := r.ReadAt(make([]byte, 500), 0)
	if !errors.Is(err, ErrBadRange) {
		t.Fatalf("err = %v, want ErrBadRange", err)
	}
	if n != maxShortReplies+1 || hits.Load() != maxShortReplies+1 {
		t.Errorf("n = %d, requests = %d, want %d of each", n, hits.Load(), maxShortReplies+1)
	}
}

// step scripts the answer to one request of a stepServer.
type step struct {
	// cut drops the connection after sending after body bytes, with the
	// full Content-Length promised.
	cut   bool
	after int

	// stall sends after body bytes and then goes silent until the client
	// gives up.
	stall bool

	// limit answers only this many bytes of the requested range.
	limit int

	// etag is the ETag of the answer; empty means "v1".
	etag string

	// status answers with this code and no content.
	status int

	// full answers 200 with the whole resource, as a server that ignores
	// Range does.
	full bool
}

// stepServer answers request n with steps[n], and normally once the steps run
// out. It records the Range and If-Range header of every request.
type stepServer struct {
	steps []step

	mu       sync.Mutex
	ranges   []string
	ifRanges []string
}

// syncBuffer is a bytes.Buffer that handler goroutines and the test can use
// at the same time.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (h *stepServer) ifRangeValues() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.ifRanges)
}

func (h *stepServer) requests() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.ranges)
}

func (h *stepServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	n := len(h.ranges)
	h.ranges = append(h.ranges, r.Header.Get("Range"))
	h.ifRanges = append(h.ifRanges, r.Header.Get("If-Range"))
	h.mu.Unlock()
	var s step
	if n < len(h.steps) {
		s = h.steps[n]
	}
	w.Header().Set("ETag", cmp.Or(s.etag, `"v1"`))
	w.Header().Set("Last-Modified", rangeMod.Format(http.TimeFormat))
	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}
	body := rangeData
	if s.full {
		w.WriteHeader(http.StatusOK)
	} else {
		var first, last int
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &first, &last); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		last = min(last, len(rangeData)-1)
		if s.limit > 0 {
			last = min(last, first+s.limit-1)
		}
		body = rangeData[first : last+1]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, last, len(rangeData)))
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusPartialContent)
	}
	if s.cut || s.stall {
		_, _ = w.Write(body[:s.after])
		w.(http.Flusher).Flush()
		if s.stall {
			<-r.Context().Done()
		}
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write(body)
}

// stepReader serves h from memory and returns a reader for the 1000-byte
// resource at its URL.
func stepReader(t *testing.T, h http.Handler, cfg Config, v Validator) *RangeReader {
	t.Helper()
	base, tr := memServer(t, h)
	cfg.Transport = tr
	u, _ := url.Parse(base + "/file")
	return NewRangeReader(newTestClient(t, cfg), u, int64(len(rangeData)), v)
}

func TestRangeReaderRetry(t *testing.T) {
	t.Parallel()
	etag := Validator{ETag: `"v1"`}
	tests := []struct {
		name     string
		v        Validator
		steps    []step
		want     int // bytes returned
		wantErr  error
		wantHTTP int // status of an expected *Error
		ranges   []string
	}{
		{
			name: "cut once recovers", v: etag, want: 1000,
			steps:  []step{{cut: true, after: 100}},
			ranges: []string{"bytes=0-999", "bytes=100-999"},
		},
		{
			name: "cut once with Last-Modified", v: Validator{LastModified: rangeMod}, want: 1000,
			steps:  []step{{cut: true, after: 300}},
			ranges: []string{"bytes=0-999", "bytes=300-999"},
		},
		{
			name: "cut before the first byte", v: etag, want: 1000,
			steps:  []step{{cut: true, after: 0}},
			ranges: []string{"bytes=0-999", "bytes=0-999"},
		},
		{
			name: "cut twice in a row fails", v: etag, want: 150, wantErr: io.ErrUnexpectedEOF,
			steps:  []step{{cut: true, after: 100}, {cut: true, after: 50}},
			ranges: []string{"bytes=0-999", "bytes=100-999"},
		},
		{
			name: "cut again after a recovery", v: etag, want: 1000,
			steps: []step{
				{cut: true, after: 50},
				{limit: 200},
				{cut: true, after: 30},
				{limit: 300},
				{cut: true, after: 10},
			},
			ranges: []string{"bytes=0-999", "bytes=50-999", "bytes=250-999", "bytes=280-999", "bytes=580-999", "bytes=590-999"},
		},
		{
			name: "ETag changed on the retry", v: etag, want: 100, wantErr: ErrChanged,
			steps:  []step{{cut: true, after: 100}, {etag: `"v2"`}},
			ranges: []string{"bytes=0-999", "bytes=100-999"},
		},
		{
			name: "200 answer to the retry", v: etag, want: 100, wantErr: ErrChanged,
			steps:  []step{{cut: true, after: 100}, {full: true}},
			ranges: []string{"bytes=0-999", "bytes=100-999"},
		},
		{
			name: "no validator, no retry", want: 100, wantErr: io.ErrUnexpectedEOF,
			steps:  []step{{cut: true, after: 100}},
			ranges: []string{"bytes=0-999"},
		},
		{
			name: "weak ETag only, no retry", v: Validator{ETag: `"v1"`, Weak: true}, want: 100, wantErr: io.ErrUnexpectedEOF,
			steps:  []step{{cut: true, after: 100}},
			ranges: []string{"bytes=0-999"},
		},
		{
			name: "server ignores Range, no retry", v: etag, want: 500, wantErr: io.ErrUnexpectedEOF,
			steps:  []step{{full: true, cut: true, after: 500}},
			ranges: []string{"bytes=0-999"},
		},
		{
			name: "error status, no retry", v: etag, wantHTTP: 500,
			steps:  []step{{status: 500}},
			ranges: []string{"bytes=0-999"},
		},
		{
			name: "error status on the retry", v: etag, want: 100, wantHTTP: 500,
			steps:  []step{{cut: true, after: 100}, {status: 500}},
			ranges: []string{"bytes=0-999", "bytes=100-999"},
		},
		{
			name: "412 on the retry", v: etag, want: 100, wantErr: ErrChanged,
			steps:  []step{{cut: true, after: 100}, {status: 412}},
			ranges: []string{"bytes=0-999", "bytes=100-999"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := &stepServer{steps: tc.steps}
			r := stepReader(t, h, Config{RetryTimeout: -1}, tc.v)
			p := make([]byte, len(rangeData))
			n, err := r.ReadAt(p, 0)
			if tc.wantHTTP != 0 {
				var he *Error
				if !errors.As(err, &he) || he.Status != tc.wantHTTP {
					t.Errorf("err = %v, want status %d", err, tc.wantHTTP)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if n != tc.want {
				t.Errorf("n = %d, want %d", n, tc.want)
			}
			if !bytes.Equal(p[:n], rangeData[:n]) {
				t.Error("bytes differ from the resource")
			}
			if got := h.requests(); !slices.Equal(got, tc.ranges) {
				t.Errorf("requests = %v, want %v", got, tc.ranges)
			}
			for i, v := range h.ifRangeValues() {
				if want := tc.v.ETag; want != "" && !tc.v.Weak && v != want {
					t.Errorf("request %d: If-Range = %q, want %q", i, v, want)
				}
			}
		})
	}
}

func TestRangeReaderRetryLogs(t *testing.T) {
	t.Parallel()
	var buf syncBuffer
	lg := logx.New(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	h := &stepServer{steps: []step{{cut: true, after: 100}}}
	r := stepReader(t, h, Config{Logger: lg}, Validator{ETag: `"v1"`})
	if _, err := r.ReadAt(make([]byte, 1000), 0); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"httpx: range retry", "offset=100", "unexpected EOF", "url="} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
}

func TestRangeReaderRetryStall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := &stepServer{steps: []step{{stall: true, after: 100}}}
		r := stepReader(t, h, Config{StallTimeout: 10 * time.Second}, Validator{ETag: `"v1"`})
		p := make([]byte, 1000)
		start := time.Now()
		n, err := r.ReadAt(p, 0)
		if err != nil || n != 1000 || !bytes.Equal(p, rangeData) {
			t.Fatalf("n=%d err=%v", n, err)
		}
		if d := time.Since(start); d != 10*time.Second {
			t.Errorf("recovered after %v, want 10s", d)
		}
		if got, want := h.requests(), []string{"bytes=0-999", "bytes=100-999"}; !slices.Equal(got, want) {
			t.Errorf("requests = %v, want %v", got, want)
		}
	})
}

func TestRangeReaderRetryStallTwice(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := &stepServer{steps: []step{{stall: true, after: 100}, {stall: true, after: 20}}}
		r := stepReader(t, h, Config{StallTimeout: 10 * time.Second}, Validator{ETag: `"v1"`})
		n, err := r.ReadAt(make([]byte, 1000), 0)
		if !errors.Is(err, ErrStalled) || n != 120 {
			t.Errorf("n=%d err=%v", n, err)
		}
		if got := len(h.requests()); got != 2 {
			t.Errorf("%d requests, want 2", got)
		}
	})
}

func TestRangeReaderRetryContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := &stepServer{steps: []step{{stall: true, after: 100}}}
		// A disabled stall timer leaves the caller's context as the only
		// way out of the silent body.
		r := stepReader(t, h, Config{StallTimeout: -1}, Validator{ETag: `"v1"`})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		type result struct {
			n   int
			err error
		}
		done := make(chan result, 1)
		go func() {
			n, err := r.ReadAtContext(ctx, make([]byte, 1000), 0)
			done <- result{n, err}
		}()
		synctest.Wait() // the body is silent after 100 bytes
		cancel()
		res := <-done
		if !errors.Is(res.err, context.Canceled) || res.n != 100 {
			t.Errorf("n=%d err=%v", res.n, res.err)
		}
		if got := len(h.requests()); got != 1 {
			t.Errorf("%d requests, want 1", got)
		}
	})
}

func TestRangeReaderRetryDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := &stepServer{steps: []step{{stall: true, after: 100}}}
		r := stepReader(t, h, Config{StallTimeout: -1}, Validator{ETag: `"v1"`})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		n, err := r.ReadAtContext(ctx, make([]byte, 1000), 0)
		if !errors.Is(err, context.DeadlineExceeded) || n != 100 {
			t.Errorf("n=%d err=%v", n, err)
		}
		if got := len(h.requests()); got != 1 {
			t.Errorf("%d requests, want 1", got)
		}
	})
}
