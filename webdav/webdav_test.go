package webdav

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx"
)

var testMod = time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

var testData = func() []byte {
	b := make([]byte, 5000)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}()

// davHandler answers OPTIONS like a WebDAV server and serves testData for
// GET on /dav/file.bin.
func davHandler(etag string, gets *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("DAV", "1, 2")
			w.Header().Set("Allow", "OPTIONS, GET, PROPFIND")
		case http.MethodGet:
			if gets != nil {
				gets.Add(1)
			}
			if r.URL.Path != "/dav/file.bin" {
				http.NotFound(w, r)
				return
			}
			if etag != "" {
				w.Header().Set("ETag", etag)
			}
			http.ServeContent(w, r, "file.bin", testMod, bytes.NewReader(testData))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

func dial(t *testing.T, srv *httptest.Server, o *Options) *FS {
	t.Helper()
	if o == nil {
		o = &Options{}
	}
	f, err := Dial(context.Background(), srv.URL+"/dav/", use(o))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// openTest returns a File for /dav/file.bin without a PROPFIND.
func openTest(t *testing.T, f *FS, etag string, size int64) *File {
	t.Helper()
	info := &fileInfo{name: "file.bin", size: size, mod: testMod, attr: Attr{ETag: etag}}
	return f.newFile("file.bin", info)
}

func TestOptionsResolved(t *testing.T) {
	t.Parallel()
	r, err := (*Options)(nil).resolved()
	if err != nil {
		t.Fatal(err)
	}
	if r.DialTimeout != DefaultDialTimeout || r.MaxInFlight != DefaultMaxInFlight || r.MaxRangeBytes != DefaultMaxRangeBytes ||
		r.ReadAheadBytes != DefaultReadAheadBytes || r.UserAgent != DefaultUserAgent || r.RetryTimeout != DefaultRetryTimeout ||
		r.MaxReadFile != DefaultMaxReadFile || r.MaxOpenFiles != DefaultMaxOpenFiles || r.MaxRedirects != DefaultMaxRedirects || r.StallTimeout != DefaultStallTimeout {
		t.Errorf("defaults not applied: %+v", r)
	}
	neg, err := (&Options{RetryTimeout: -1, ReadAheadBytes: -1}).resolved()
	if err != nil || neg.RetryTimeout != -1 || neg.ReadAheadBytes != -1 {
		t.Errorf("negative retry/stall must stay: %+v, %v", neg, err)
	}
	bad := []Options{
		{DialTimeout: -1}, {MaxInFlight: -1}, {MaxOpenFiles: -1}, {MaxOpenFiles: 1<<16 + 1}, {MaxRangeBytes: -1}, {MaxReadFile: -5},
		{Extensions: []string{"dropbox"}}, {MaxRedirects: -2}, {StallTimeout: -1}, {ReadAheadBytes: 65 << 20}, {ResponseHeaderTimeout: -time.Second},
	}
	for i, o := range bad {
		if _, err := o.resolved(); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("case %d: want error for %+v", i, o)
		}
	}
	if _, err := (&Options{Extensions: []string{"oc"}}).resolved(); err != nil {
		t.Errorf("oc extension: %v", err)
	}
	cfg := r.httpConfig()
	if cfg.Auth == nil || cfg.UserAgent != DefaultUserAgent {
		t.Errorf("httpConfig = %+v", cfg)
	}
}

func TestWireURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in, want string
		err      bool
	}{
		{"webdav://h/dav", "http://h/dav/", false},
		{"webdavs://h:8443/a/b/", "https://h:8443/a/b/", false},
		{"http://h", "http://h/", false},
		{"HTTPS://h/x?q=1#frag", "https://h/x/", false},
		{"webdavs://me:secret@h/x", "https://me@h/x/", false},
		{"webdav://h/a%20b/", "http://h/a%20b/", false},
		{"ftp://h/", "", true},
		{"webdav:///x", "", true},
	}
	for _, tc := range tests {
		u, err := url.Parse(tc.in)
		if err != nil {
			t.Fatal(err)
		}
		w, err := wireURL(u)
		if (err != nil) != tc.err {
			t.Errorf("%s: err = %v", tc.in, err)
			continue
		}
		if err == nil && w.String() != tc.want {
			t.Errorf("%s: got %s, want %s", tc.in, w, tc.want)
		}
	}
}

func TestURLFor(t *testing.T) {
	t.Parallel()
	mk := func(base, prefix string) *FS {
		u, _ := url.Parse(base)
		w, _ := wireURL(u)
		return &FS{c: &core{base: w}, prefix: prefix}
	}
	tests := []struct {
		name   string
		base   string
		prefix string
		in     string
		dir    bool
		want   string
	}{
		{"root", "http://h/dav/", "", ".", true, "http://h/dav/"},
		{"root file", "http://h/dav/", "", "a.txt", false, "http://h/dav/a.txt"},
		{"nested dir", "http://h/dav/", "", "a/b", true, "http://h/dav/a/b/"},
		{"spaces and specials", "http://h/dav/", "", "a b/c%d#e?f+g", false, "http://h/dav/a%20b/c%25d%23e%3Ff+g"},
		{"unicode", "http://h/dav/", "", "ünï.txt", false, "http://h/dav/%C3%BCn%C3%AF.txt"},
		{"view root", "http://h/dav/", "sub", ".", true, "http://h/dav/sub/"},
		{"view file", "http://h/dav/", "sub/x", "f", false, "http://h/dav/sub/x/f"},
		{"encoded base", "http://h/a%20b/", "", "c", false, "http://h/a%20b/c"},
	}
	for _, tc := range tests {
		if got := mk(tc.base, tc.prefix).urlFor(tc.in, tc.dir).String(); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
	if got := mk("http://h/dav/", "d").join("x"); got != "d/x" {
		t.Errorf("join = %q", got)
	}
}

func TestDialProbe(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
		is      error
	}{
		{"class 1", func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("DAV", "1, 2, 3") }, "", nil},
		{"class 1 in a second header", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("DAV", "extended-mkcol")
			w.Header().Add("DAV", " 1 ")
		}, "", nil},
		{"no DAV header", func(_ http.ResponseWriter, _ *http.Request) {}, "does not look like a WebDAV server", errors.ErrUnsupported},
		{"class 2 only", func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("DAV", "2") }, "does not look like", errors.ErrUnsupported},
		{"404", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, "404", gofs.ErrNotExist},
		{"403", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }, "403", gofs.ErrPermission},
		{"401 without credentials", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(401)
		}, "AllowInsecureAuth", gofs.ErrPermission},
		{"405 then PROPFIND 207", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions {
				w.WriteHeader(405)
				return
			}
			if r.Method != "PROPFIND" || r.Header.Get("Depth") != "0" {
				t.Errorf("fallback sent %s depth %q", r.Method, r.Header.Get("Depth"))
			}
			b, _ := io.ReadAll(r.Body)
			if !bytes.Contains(b, []byte("resourcetype")) {
				t.Errorf("body = %s", b)
			}
			w.WriteHeader(207)
		}, "", nil},
		{"501 then PROPFIND 405", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions {
				w.WriteHeader(501)
				return
			}
			w.WriteHeader(405)
		}, "405", errors.ErrUnsupported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			f, err := Dial(context.Background(), srv.URL, use(&Options{RetryTimeout: -1}))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if f.Type() != "webdav" {
					t.Errorf("Type = %q", f.Type())
				}
				_ = f.Close()
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("err = %v, want Is %v", err, tc.is)
			}
		})
	}
}

func TestDialErrors(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"ftp://h/", "webdav:///x", "://bad", "http://h/", "webdav://h/"} {
		_, err := Dial(context.Background(), in, use(&Options{DialTimeout: time.Millisecond, RetryTimeout: -1}))
		if err == nil {
			t.Errorf("Dial(%q): want error", in)
		}
	}
	if _, err := Dial(context.Background(), "http://h/", use(&Options{DialTimeout: -1})); err == nil {
		t.Error("bad options accepted")
	}
}

func TestDialSendsOnlyReadOnlyMethods(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var methods []string
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		ua = r.Header.Get("User-Agent")
		mu.Unlock()
		davHandler("", nil)(w, r)
	}))
	defer srv.Close()
	f := dial(t, srv, nil)
	file := openTest(t, f, `"e"`, int64(len(testData)))
	if _, err := file.ReadAt(make([]byte, 10), 0); err != nil {
		t.Fatal(err)
	}
	for _, m := range methods {
		switch m {
		case "OPTIONS", "PROPFIND", "HEAD", "GET":
		default:
			t.Errorf("method %s sent", m)
		}
	}
	if ua != DefaultUserAgent {
		t.Errorf("User-Agent = %q", ua)
	}
}

func TestStaticCredentialFromURL(t *testing.T) {
	t.Parallel()
	var sawAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "me" || pass != "s3cret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="r"`)
			w.WriteHeader(401)
			return
		}
		sawAuth.Store(user)
		w.Header().Set("DAV", "1")
	}))
	defer srv.Close()
	u := strings.Replace(srv.URL, "http://", "http://me:s3cret@", 1)
	f, err := Dial(context.Background(), u, use(&Options{AllowInsecureAuth: true}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if sawAuth.Load() != "me" {
		t.Error("credential from URL not used")
	}
	// Without AllowInsecureAuth the password stays home.
	if _, err := Dial(context.Background(), u); err == nil || !strings.Contains(err.Error(), "AllowInsecureAuth") {
		t.Errorf("err = %v", err)
	}
	if strings.Contains(fmt.Sprint(err), "s3cret") {
		t.Error("password in error")
	}
}

func TestOpenerRegistered(t *testing.T) {
	t.Parallel()
	var prov atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="r"`)
			w.WriteHeader(401)
			return
		}
		w.Header().Set("DAV", "1")
	}))
	defer srv.Close()
	p := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		prov.Add(1)
		if req.URL == nil || req.URL.Host == "" {
			t.Errorf("URL = %v", req.URL)
		}
		return fs.Credentials{Username: "u", Password: "p"}, nil
	})
	// The opener maps webdav:// to http://, and AllowInsecureAuth cannot
	// come from a URL, so use https-free server with a provider that is
	// not reached: Basic over http is refused.
	_, err := fs.Open(context.Background(), strings.Replace(srv.URL, "http://", "webdav://", 1)+"/dav/", fs.WithCredentials(p))
	if err == nil || !strings.Contains(err.Error(), "AllowInsecureAuth") {
		t.Errorf("err = %v", err)
	}
	if prov.Load() != 0 {
		t.Error("provider called for a refused Basic challenge")
	}

	open := httptest.NewServer(davHandler("", nil))
	defer open.Close()
	got, err := fs.Open(context.Background(), strings.Replace(open.URL, "http://", "webdav://", 1)+"/dav/?retrytimeout=5s&maxconns=2")
	if err != nil {
		t.Fatal(err)
	}
	if got.Type() != "webdav" {
		t.Errorf("Type = %q", got.Type())
	}
	_ = got.(*FS).Close()

	for _, bad := range []string{"?bogus=1", "?maxconns=1&maxconns=2", "?maxconns=x", "?ext=zzz", "?crossorigin=maybe"} {
		if _, err := fs.Open(context.Background(), "webdav://127.0.0.1:1/dav/"+bad); err == nil {
			t.Errorf("query %s accepted", bad)
		}
	}
}

func TestFileReadAt(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler(`"v1"`, nil))
	t.Cleanup(srv.Close)
	size := int64(len(testData))
	tests := []struct {
		name string
		size int64
		off  int64
		n    int
		want []byte
		err  error
	}{
		{"start", size, 0, 10, testData[:10], nil},
		{"middle", size, 1234, 100, testData[1234:1334], nil},
		{"to end", size, size - 10, 10, testData[size-10:], nil},
		{"past end", size, size - 5, 20, testData[size-5:], io.EOF},
		{"at end", size, size, 5, nil, io.EOF},
		{"unknown size past end", -1, size - 5, 20, testData[size-5:], io.EOF},
		{"unknown size at end", -1, size, 5, nil, io.EOF},
		{"empty read", size, 3, 0, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := dial(t, srv, nil)
			file := openTest(t, f, `"v1"`, tc.size)
			p := make([]byte, tc.n)
			n, err := file.ReadAt(p, tc.off)
			if !errors.Is(err, tc.err) {
				t.Errorf("err = %v, want %v", err, tc.err)
			}
			if !bytes.Equal(p[:n], tc.want) {
				t.Errorf("got %d bytes, want %d", n, len(tc.want))
			}
		})
	}
}

func TestFileReadAtSplitsLargeReads(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var ranges []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			mu.Lock()
			ranges = append(ranges, r.Header.Get("Range"))
			mu.Unlock()
		}
		davHandler(`"v1"`, nil)(w, r)
	}))
	defer srv.Close()
	f := dial(t, srv, &Options{MaxRangeBytes: 2000})
	file := openTest(t, f, `"v1"`, int64(len(testData)))
	p := make([]byte, 4500)
	if n, err := file.ReadAt(p, 100); err != nil || n != 4500 || !bytes.Equal(p, testData[100:4600]) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if len(ranges) != 3 || ranges[0] != "bytes=100-2099" || ranges[2] != "bytes=4100-4599" {
		t.Errorf("ranges = %v", ranges)
	}
}

func TestFileReadAtConcurrent(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler(`"v1"`, nil))
	defer srv.Close()
	f := dial(t, srv, nil)
	file := openTest(t, f, `"v1"`, int64(len(testData)))
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			off := int64(i * 100)
			p := make([]byte, 100)
			if n, err := file.ReadAt(p, off); err != nil || !bytes.Equal(p[:n], testData[off:off+100]) {
				t.Errorf("off %d: %v", off, err)
			}
		}()
	}
	wg.Wait()
}

func TestFileRead(t *testing.T) {
	t.Parallel()
	var gets atomic.Int32
	srv := httptest.NewServer(davHandler(`"v1"`, &gets))
	defer srv.Close()
	f := dial(t, srv, &Options{ReadAheadBytes: 1024})
	file := openTest(t, f, `"v1"`, int64(len(testData)))
	// Small reads come from one read-ahead buffer.
	var got []byte
	p := make([]byte, 100)
	for i := 0; i < 5; i++ {
		n, err := file.Read(p)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, p[:n]...)
	}
	if !bytes.Equal(got, testData[:500]) || gets.Load() != 1 {
		t.Errorf("got %d bytes in %d GETs", len(got), gets.Load())
	}
	// A whole-file io.ReadAll reaches EOF with the right content.
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(all, testData) {
		t.Fatalf("ReadAll: %d bytes, err %v", len(all), err)
	}
	// A read as large as the read-ahead goes straight to the caller's buffer.
	gets.Store(0)
	_, _ = file.Seek(2048, io.SeekStart)
	big := make([]byte, 2048)
	if n, err := file.Read(big); err != nil || n != 2048 || !bytes.Equal(big, testData[2048:4096]) || gets.Load() != 1 {
		t.Errorf("direct read: n=%d err=%v gets=%d", n, err, gets.Load())
	}
	if n, err := file.Read(nil); n != 0 || err != nil {
		t.Errorf("empty Read = %d, %v", n, err)
	}
}

func TestFileReadUnknownSize(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler(`"v1"`, nil))
	defer srv.Close()
	f := dial(t, srv, &Options{ReadAheadBytes: 1500})
	file := openTest(t, f, `"v1"`, -1)
	all, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(all, testData) {
		t.Fatalf("%d bytes, err %v", len(all), err)
	}
	if _, err := file.Seek(0, io.SeekEnd); err == nil {
		t.Error("SeekEnd without size succeeded")
	}
	if file.info.Size() != 0 {
		t.Errorf("Size = %d", file.info.Size())
	}
}

func TestFileSeek(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler(`"v1"`, nil))
	defer srv.Close()
	f := dial(t, srv, nil)
	file := openTest(t, f, `"v1"`, 5000)
	tests := []struct {
		off    int64
		whence int
		want   int64
		ok     bool
	}{
		{10, io.SeekStart, 10, true},
		{5, io.SeekCurrent, 15, true},
		{-100, io.SeekEnd, 4900, true},
		{0, io.SeekEnd, 5000, true},
		{9000, io.SeekStart, 9000, true},
		{-1, io.SeekStart, 0, false},
		{0, 9, 0, false},
		{1 << 62, io.SeekStart, 1 << 62, true},
		{1 << 62, io.SeekCurrent, 0, false},
	}
	for i, tc := range tests {
		got, err := file.Seek(tc.off, tc.whence)
		if (err == nil) != tc.ok || (tc.ok && got != tc.want) {
			t.Errorf("case %d: got %d, %v", i, got, err)
		}
		if err != nil && !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("case %d: err %v should match ErrInvalid", i, err)
		}
	}
	// Reading past the end gives EOF.
	_, _ = file.Seek(9000, io.SeekStart)
	if n, err := file.Read(make([]byte, 5)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("Read past end = %d, %v", n, err)
	}
}

func TestFileChanged(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler(`"v2"`, nil))
	defer srv.Close()
	f := dial(t, srv, nil)
	file := openTest(t, f, `"v1"`, 5000) // the server now has v2
	_, err := file.ReadAt(make([]byte, 10), 0)
	if !errors.Is(err, ErrChanged) || !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadAt err = %v", err)
	}
	var pe *gofs.PathError
	if !errors.As(err, &pe) || pe.Op != "read" || pe.Path != "file.bin" {
		t.Errorf("err = %#v", err)
	}
	if _, err := file.Read(make([]byte, 10)); !errors.Is(err, ErrChanged) {
		t.Errorf("Read err = %v", err)
	}
}

func TestFileWeakETagUsesLastModified(t *testing.T) {
	t.Parallel()
	var ifRange atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			ifRange.Store(r.Header.Get("If-Range"))
		}
		davHandler(`W/"v1"`, nil)(w, r)
	}))
	defer srv.Close()
	f := dial(t, srv, nil)
	file := openTest(t, f, `W/"v1"`, 5000)
	if _, err := file.ReadAt(make([]byte, 10), 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := ifRange.Load().(string); got != testMod.Format(http.TimeFormat) {
		t.Errorf("If-Range = %q", got)
	}
}

func TestFileErrors(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dav/gone":
			w.WriteHeader(410)
		case "/dav/denied":
			w.WriteHeader(403)
		case "/dav/boom":
			w.WriteHeader(500)
		default:
			davHandler("", nil)(w, r)
		}
	}))
	defer srv.Close()
	f := dial(t, srv, &Options{RetryTimeout: -1})
	tests := []struct {
		name   string
		is     error
		status int
	}{
		{"gone", gofs.ErrNotExist, 410},
		{"denied", gofs.ErrPermission, 403},
		{"boom", nil, 500},
	}
	for _, tc := range tests {
		info := &fileInfo{name: tc.name, size: 10}
		file := f.newFile(tc.name, info)
		_, err := file.ReadAt(make([]byte, 5), 0)
		var we *Error
		if !errors.As(err, &we) || we.Status != tc.status || we.Op != "GET" || we.Path != "/dav/"+tc.name {
			t.Errorf("%s: err = %#v", tc.name, err)
			continue
		}
		if tc.is != nil && !errors.Is(err, tc.is) {
			t.Errorf("%s: err %v should match %v", tc.name, err, tc.is)
		}
		if tc.status == 500 && (errors.Is(err, gofs.ErrNotExist) || errors.Is(err, gofs.ErrPermission)) {
			t.Errorf("500 must not map to a sentinel")
		}
	}
}

func TestErrorUnwrap(t *testing.T) {
	t.Parallel()
	tests := []struct {
		status int
		is     error
	}{
		{404, gofs.ErrNotExist}, {410, gofs.ErrNotExist}, {401, gofs.ErrPermission}, {403, gofs.ErrPermission},
		{405, errors.ErrUnsupported}, {501, errors.ErrUnsupported},
	}
	for _, tc := range tests {
		e := &Error{Op: "PROPFIND", Path: "/x", Status: tc.status}
		if !errors.Is(e, tc.is) || !strings.Contains(e.Error(), fmt.Sprint(tc.status)) {
			t.Errorf("%d: %v", tc.status, e)
		}
	}
	cause := errors.New("cause")
	if !errors.Is(&Error{Status: 500, Err: cause}, cause) {
		t.Error("Err not unwrapped")
	}
	if e := (&Error{Op: "PROPFIND", Path: "/d/", Status: 403, Precondition: "propfind-finite-depth"}); !strings.Contains(e.Error(), "propfind-finite-depth") {
		t.Errorf("Error() = %q", e)
	}
	if (&Error{Status: 500}).Unwrap() != nil {
		t.Error("500 unwraps to a sentinel")
	}
}

func TestFileClosedAndContext(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler(`"v1"`, nil))
	defer srv.Close()
	f := dial(t, srv, nil)
	file := openTest(t, f, `"v1"`, 5000)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := file.ReadAtContext(canceled, make([]byte, 5), 0); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadAtContext err = %v", err)
	}
	if _, err := file.ReadContext(canceled, make([]byte, 5)); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadContext err = %v", err)
	}
	if _, err := file.SeekContext(canceled, 0, io.SeekStart); !errors.Is(err, context.Canceled) {
		t.Errorf("SeekContext err = %v", err)
	}
	if _, err := file.ReadDirContext(canceled, 1); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadDirContext err = %v", err)
	}
	if _, err := file.ReadDir(1); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadDir err = %v", err)
	}
	if _, err := file.ReadAt(make([]byte, 1), -1); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("negative offset err = %v", err)
	}
	if fi, err := file.Stat(); err != nil || fi.Name() != "file.bin" {
		t.Errorf("Stat = %v, %v", fi, err)
	}
	if file.PreferredReadSize() != DefaultReadAheadBytes {
		t.Errorf("PreferredReadSize = %d", file.PreferredReadSize())
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("second Close = %v", err)
	}
	for name, err := range map[string]error{
		"ReadAt": func() error { _, err := file.ReadAt(make([]byte, 1), 0); return err }(),
		"Read":   func() error { _, err := file.Read(make([]byte, 1)); return err }(),
		"Seek":   func() error { _, err := file.Seek(0, 0); return err }(),
		"Stat":   func() error { _, err := file.Stat(); return err }(),
	} {
		if !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("%s after Close: %v", name, err)
		}
	}
}

func TestFSCloseFailsOpenFiles(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler(`"v1"`, nil))
	defer srv.Close()
	f := dial(t, srv, nil)
	file := openTest(t, f, `"v1"`, 5000)
	view := &FS{c: f.c, prefix: "x", sub: true}
	_ = view.Close() // does nothing
	if _, err := file.ReadAt(make([]byte, 5), 0); err != nil {
		t.Fatalf("after view Close: %v", err)
	}
	_ = f.Close()
	_ = f.Close()
	if _, err := file.ReadAt(make([]byte, 5), 0); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("ReadAt after FS.Close: %v", err)
	}
	if _, err := file.Stat(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after FS.Close: %v", err)
	}
	if _, err := f.ReadFileContext(context.Background(), "file.bin"); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("ReadFile after Close: %v", err)
	}
}

func TestFSCloseInterruptsRead(t *testing.T) {
	t.Parallel()
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("DAV", "1")
			return
		}
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	f := dial(t, srv, nil)
	file := openTest(t, f, `"v1"`, 5000)
	errc := make(chan error, 1)
	go func() { _, err := file.ReadAt(make([]byte, 5), 0); errc <- err }()
	<-started
	_ = f.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Error("read succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not interrupt the read")
	}
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler(`"v1"`, nil))
	defer srv.Close()
	f := dial(t, srv, nil)
	u := f.urlFor("file.bin", false)
	ctx := context.Background()
	tests := []struct {
		name string
		opts Options
		size int64
		err  error
		n    int
	}{
		{"exact size", Options{}, 5000, nil, 5000},
		{"unknown size", Options{}, -1, nil, 5000},
		{"over MaxReadFile", Options{MaxReadFile: 4000}, 5000, gofs.ErrInvalid, 0},
		{"unknown size over MaxReadFile", Options{MaxReadFile: 4000}, -1, gofs.ErrInvalid, 0},
		{"smaller than reported", Options{}, 6000, httpx.ErrChanged, 0},
		{"larger than reported", Options{}, 4000, gofs.ErrInvalid, 0},
	}
	for _, tc := range tests {
		o, _ := tc.opts.resolved()
		c := &core{client: f.c.client, opts: o, base: f.c.base}
		b, err := c.readAll(ctx, u, &fileInfo{size: tc.size})
		if tc.err == nil && (err != nil || len(b) != tc.n) {
			t.Errorf("%s: %d bytes, err %v", tc.name, len(b), err)
		}
		if tc.err != nil && !errors.Is(err, tc.err) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.err)
		}
	}
	// A non-200 status is an error.
	if _, err := f.c.readAll(ctx, f.urlFor("missing", false), &fileInfo{size: 1}); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
}

func TestFSMethodsValidateNames(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(davHandler("", nil))
	defer srv.Close()
	f := dial(t, srv, nil)
	for _, name := range []string{"/abs", "a/../b", "", "a//b", "../x"} {
		if _, err := f.Open(name); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("Open(%q) = %v", name, err)
		}
		if _, err := f.Stat(name); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("Stat(%q) = %v", name, err)
		}
		if _, err := f.ReadDir(name); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("ReadDir(%q) = %v", name, err)
		}
		if _, err := f.ReadFile(name); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("ReadFile(%q) = %v", name, err)
		}
		if _, err := f.Sub(name); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("Sub(%q) = %v", name, err)
		}
	}
}

func TestFileInfo(t *testing.T) {
	t.Parallel()
	fi := &fileInfo{name: "a.txt", size: 12, mod: testMod, attr: Attr{ETag: `W/"x"`, FileID: "42", ContentType: "text/plain"}}
	if fi.Name() != "a.txt" || fi.Size() != 12 || fi.IsDir() || fi.Mode() != 0o444 || !fi.ModTime().Equal(testMod) {
		t.Errorf("fileInfo = %+v", fi)
	}
	if fi.Version() != `W/"x"` || fi.FileID() != "42" {
		t.Errorf("identity = %q %q", fi.Version(), fi.FileID())
	}
	if id, ok := fs.FileID(fi); !ok || id != "42" {
		t.Errorf("fs.FileID = %q %v", id, ok)
	}
	a := fi.Sys().(*Attr)
	a.ETag = "changed"
	if fi.attr.ETag != `W/"x"` {
		t.Error("Sys returned the internal Attr")
	}
	d := &fileInfo{name: "d", dir: true, size: -1}
	if d.Mode() != gofs.ModeDir|0o555 || d.Size() != 0 || !d.IsDir() {
		t.Errorf("dir = %v size %d", d.Mode(), d.Size())
	}
	de := dirEntry{info: d}
	if de.Name() != "d" || !de.IsDir() || de.Type() != gofs.ModeDir {
		t.Errorf("dirEntry = %v", de)
	}
	if got, err := de.Info(); err != nil || got != gofs.FileInfo(d) {
		t.Errorf("Info = %v %v", got, err)
	}
	if fi.String() == "" || de.String() == "" {
		t.Error("empty String")
	}
}

func TestFileReadNoReadAhead(t *testing.T) {
	t.Parallel()
	var gets atomic.Int32
	srv := httptest.NewServer(davHandler(`"v1"`, &gets))
	defer srv.Close()
	f := dial(t, srv, &Options{ReadAheadBytes: -1})
	file := openTest(t, f, `"v1"`, int64(len(testData)))
	p := make([]byte, 10)
	for i := 0; i < 3; i++ {
		if n, err := file.Read(p); err != nil || n != 10 {
			t.Fatalf("Read = %d %v", n, err)
		}
	}
	if gets.Load() != 3 {
		t.Errorf("GETs = %d, want 3 (no buffer)", gets.Load())
	}
	if file.PreferredReadSize() != DefaultReadAheadBytes {
		t.Errorf("PreferredReadSize = %d", file.PreferredReadSize())
	}
}

// use turns an Options struct into an Option, for tests that set several fields.
func use(o *Options) fs.OpenOption {
	if o == nil {
		return Option(func(*Options) {})
	}
	c := *o
	return Option(func(d *Options) { *d = c })
}

func TestWithOptionsSetFields(t *testing.T) {
	t.Parallel()
	bearer := func(context.Context) (string, error) { return "t", nil }
	proxy := func(*http.Request) (*url.URL, error) { return nil, nil }
	rt := http.DefaultTransport
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	var o Options
	for _, opt := range []Option{
		WithBearerToken(bearer), WithInsecureAuth(), WithTLSConfig(tlsCfg), WithProxy(proxy),
		WithTransport(rt), WithTimeouts(1, 2, 3, 4), WithRetryTimeout(5), WithConnLimits(6, 7),
		WithMaxRangeBytes(8), WithReadAhead(9), WithMaxRedirects(10), WithCrossOriginRedirects(), WithUserAgent("ua"),
		WithMaxReadFile(11), WithMaxOpenFiles(15), WithInsecure(), WithListingLimits(12, 13, 14), WithExtensions("oc"), WithNoSync(),
	} {
		opt(&o)
	}
	checks := map[string]bool{
		"BearerToken": o.BearerToken != nil, "AllowInsecureAuth": o.AllowInsecureAuth,
		"TLSConfig": o.TLSConfig == tlsCfg, "Proxy": o.Proxy != nil, "Transport": o.Transport == rt,
		"timeouts":     o.DialTimeout == 1 && o.TLSHandshakeTimeout == 2 && o.ResponseHeaderTimeout == 3 && o.StallTimeout == 4,
		"RetryTimeout": o.RetryTimeout == 5, "MaxConnsPerHost": o.MaxConnsPerHost == 6, "MaxInFlight": o.MaxInFlight == 7,
		"MaxRangeBytes": o.MaxRangeBytes == 8, "ReadAheadBytes": o.ReadAheadBytes == 9, "MaxRedirects": o.MaxRedirects == 10,
		"AllowCrossOriginRedirects": o.AllowCrossOriginRedirects, "UserAgent": o.UserAgent == "ua", "MaxReadFile": o.MaxReadFile == 11, "MaxOpenFiles": o.MaxOpenFiles == 15,
		"limits": o.MaxResponseBytes == 12 && o.MaxEntries == 13 && o.MaxXMLDepth == 14, "Extensions": len(o.Extensions) == 1,
		"DisableSync": o.DisableSync, "InsecureSkipVerify": o.InsecureSkipVerify,
	}
	for name, ok := range checks {
		if !ok {
			t.Errorf("%s not set", name)
		}
	}
	ext := []string{"oc"}
	WithExtensions(ext...)(&o)
	ext[0] = "x"
	if o.Extensions[0] != "oc" {
		t.Error("WithExtensions did not copy its argument")
	}
}

func TestOpenPrecedenceAndKinds(t *testing.T) {
	t.Parallel()
	var ua atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua.Store(r.Header.Get("User-Agent"))
		w.Header().Set("DAV", "1")
	}))
	defer srv.Close()
	base := strings.Replace(srv.URL, "http://", "webdav://", 1) + "/dav/"
	ctx := context.Background()
	// Default, then query, then With* in order (the last one wins).
	for _, tc := range []struct {
		url  string
		opts []fs.OpenOption
		want string
	}{
		{base, nil, DefaultUserAgent},
		{base + "?useragent=query", nil, "query"},
		{base + "?useragent=query", []fs.OpenOption{WithUserAgent("first"), WithUserAgent("second")}, "second"},
	} {
		f, err := fs.Open(ctx, tc.url, tc.opts...)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.(*FS).Close()
		if got, _ := ua.Load().(string); got != tc.want {
			t.Errorf("%s %v: User-Agent = %q, want %q", tc.url, len(tc.opts), got, tc.want)
		}
	}
	// A webdav option with another kind of URL is rejected by fs.Open.
	if _, err := fs.Open(ctx, "memory://", WithUserAgent("x")); !errors.Is(err, fs.ErrOptionKind) {
		t.Errorf("err = %v, want ErrOptionKind", err)
	}
	// A webdav option is accepted for webdavs as well; the TLS config reaches the client.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("DAV", "1") }))
	defer tlsSrv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	f, err := fs.Open(ctx, strings.Replace(tlsSrv.URL, "https://", "webdavs://", 1)+"/", WithTLSConfig(&tls.Config{RootCAs: pool}))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.(*FS).Close()
	// fs.WithCredentials still works and a webdav option overrides it.
	if _, err := fs.Open(ctx, base, fs.WithCredentials(nil), fs.WithLogger(slog.New(slog.DiscardHandler))); err != nil {
		t.Error(err)
	}
}

func TestGroupedOptionsZeroLeavesFieldsUnchanged(t *testing.T) {
	t.Parallel()
	o := Options{DialTimeout: 1, TLSHandshakeTimeout: 2, ResponseHeaderTimeout: 3, StallTimeout: 4, MaxConnsPerHost: 5, MaxInFlight: 6, MaxOpenFiles: 16, MaxResponseBytes: 7, MaxEntries: 8, MaxXMLDepth: 9}
	WithTimeouts(0, 20, 0, 40)(&o)
	WithConnLimits(50, 0)(&o)
	WithListingLimits(0, 80, 0)(&o)
	WithMaxOpenFiles(0)(&o)
	got := []int64{int64(o.DialTimeout), int64(o.TLSHandshakeTimeout), int64(o.ResponseHeaderTimeout), int64(o.StallTimeout),
		int64(o.MaxConnsPerHost), int64(o.MaxInFlight), int64(o.MaxOpenFiles), o.MaxResponseBytes, int64(o.MaxEntries), int64(o.MaxXMLDepth)}
	want := []int64{1, 20, 3, 40, 50, 6, 16, 7, 80, 9}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestWithInsecure(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("DAV", "1") }))
	defer srv.Close()
	ctx := context.Background()
	if _, err := Dial(ctx, srv.URL+"/", WithRetryTimeout(-1)); err == nil {
		t.Fatal("untrusted certificate accepted by default")
	}
	var log bytes.Buffer
	l := slog.New(slog.NewTextHandler(&log, nil))
	f, err := Dial(ctx, srv.URL+"/", WithInsecure(), fs.WithLogger(l))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if n := strings.Count(log.String(), "verification is disabled"); n != 1 {
		t.Errorf("warnings = %d, want 1: %s", n, log.String())
	}
	// Through fs.Open too; the caller's TLSConfig is not modified.
	own := &tls.Config{MinVersion: tls.VersionTLS13}
	g, err := fs.Open(ctx, strings.Replace(srv.URL, "https://", "webdavs://", 1)+"/", WithTLSConfig(own), WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	_ = g.(*FS).Close()
	if own.InsecureSkipVerify {
		t.Error("WithInsecure modified the caller's TLSConfig")
	}
	// There is no URL parameter for it.
	if _, err := fs.Open(ctx, strings.Replace(srv.URL, "https://", "webdavs://", 1)+"/?insecure"); err == nil || !strings.Contains(err.Error(), "insecure") {
		t.Errorf("?insecure: err = %v", err)
	}
	if _, err := fs.Open(ctx, strings.Replace(srv.URL, "https://", "webdavs://", 1)+"/?insecureskipverify=true"); err == nil {
		t.Error("?insecureskipverify accepted")
	}
}

// TestInsecureWarningText: the warning has the same text as the http package's
// and carries the redacted URL, without the password, once per FS.
func TestInsecureWarningText(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("DAV", "1") }))
	defer srv.Close()
	var log bytes.Buffer
	l := slog.New(slog.NewTextHandler(&log, nil))
	u := strings.Replace(srv.URL, "https://", "https://user:hunter2@", 1) + "/"
	f, err := Dial(context.Background(), u, WithInsecure(), fs.WithLogger(l))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	out := log.String()
	if n := strings.Count(out, `msg="TLS certificate verification is disabled"`); n != 1 {
		t.Errorf("warnings = %d, want 1: %s", n, out)
	}
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "url="+srv.URL+"/") {
		t.Errorf("want a WARN with url=%s/: %s", srv.URL, out)
	}
	if strings.Contains(out, "hunter2") {
		t.Errorf("password in log: %s", out)
	}
}

// TestFileReadBufferedKeepsChecks covers reads the read-ahead buffer can
// serve: they must still fail for a finished context and after a Close, and
// they must not send a request.
func TestFileReadBufferedKeepsChecks(t *testing.T) {
	t.Parallel()
	var gets atomic.Int32
	srv := httptest.NewServer(davHandler(`"v1"`, &gets))
	defer srv.Close()
	f := dial(t, srv, &Options{ReadAheadBytes: 1024})
	file := openTest(t, f, `"v1"`, int64(len(testData)))
	p := make([]byte, 10)
	if n, err := file.Read(p); err != nil || n != 10 { // fills the buffer
		t.Fatalf("first Read = %d, %v", n, err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := file.ReadContext(canceled, p); !errors.Is(err, context.Canceled) {
		t.Errorf("buffered ReadContext with a canceled ctx = %v, want context.Canceled", err)
	}
	if n, err := file.ReadContext(context.Background(), p); err != nil || n != 10 || !bytes.Equal(p, testData[10:20]) {
		t.Errorf("buffered ReadContext = %d, %v, %q", n, err, p)
	}
	if gets.Load() != 1 {
		t.Errorf("GETs = %d, want 1", gets.Load())
	}
	_ = f.Close()
	if _, err := file.Read(p); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("buffered Read after FS.Close = %v, want ErrClosed", err)
	}
}

func TestTLSTrust(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("DAV", "1") }))
	defer srv.Close()
	ctx := context.Background()
	u := strings.Replace(srv.URL, "https://", "webdavs://", 1) + "/"
	fp := fs.Fingerprint(srv.Certificate().Raw)
	retry := WithRetryTimeout(-1)
	open := func(opts ...fs.OpenOption) error {
		f, err := fs.Open(ctx, u, append([]fs.OpenOption{retry}, opts...)...)
		if err == nil {
			_ = f.(*FS).Close()
		}
		return err
	}
	var unknown x509.UnknownAuthorityError
	if err := open(); !errors.As(err, &unknown) {
		t.Errorf("untrusted: error = %v, want unknown authority", err)
	}
	if err := open(fs.TrustFingerprints(fp)); err != nil {
		t.Errorf("pin: %v", err)
	}
	if err := open(fs.TrustFingerprints(fs.Fingerprint([]byte("x")))); err == nil {
		t.Error("wrong pin accepted")
	}
	var got fs.TrustRequest
	helper := fs.NewHelper(fs.Helper{Trust: func(_ context.Context, r fs.TrustRequest) (bool, error) { got = r; return true, nil }})
	if err := open(fs.WithCredentials(helper)); err != nil {
		t.Errorf("trust provider: %v", err)
	}
	if got.Type != "x509" || got.Fingerprint != fp || got.URL == nil || got.URL.Scheme != "webdavs" || !bytes.Equal(got.Raw, srv.Certificate().Raw) {
		t.Errorf("request = %+v", got)
	}
	no := fs.NewHelper(fs.Helper{Trust: func(context.Context, fs.TrustRequest) (bool, error) { return false, nil }})
	if err := open(fs.WithCredentials(no)); err == nil {
		t.Error("declined certificate accepted")
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	asked := false
	spy := fs.NewHelper(fs.Helper{Trust: func(context.Context, fs.TrustRequest) (bool, error) { asked = true; return false, nil }})
	if err := open(fs.WithRootCAs(pool), fs.WithCredentials(spy)); err != nil || asked {
		t.Errorf("root CAs: error = %v, asked = %v", err, asked)
	}
}
