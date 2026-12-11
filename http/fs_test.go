package http_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	gohttp "net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
	"github.com/BeatGlow/fs/internal/httpx/memnet"
	"github.com/BeatGlow/fs/internal/urlopt"
)

const bigSize = 70_000

var mod = time.Date(2024, 1, 3, 10, 1, 0, 0, time.UTC)

func content(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func tree() fstest.MapFS {
	return fstest.MapFS{
		"docs/readme.txt":    {Data: []byte("hello"), ModTime: mod},
		"docs/deep/er/x.bin": {Data: content(10), ModTime: mod},
		"a b.txt":            {Data: []byte("twelve bytes"), ModTime: mod},
		"résumé & co #1.pdf": {Data: []byte("x"), ModTime: mod},
		"q?x#y+z%41.txt":     {Data: []byte("odd"), ModTime: mod},
		"c:d.txt":            {Data: []byte("colon"), ModTime: mod},
		"big.bin":            {Data: content(bigSize), ModTime: mod},
		"empty/.keep":        {Data: nil, ModTime: mod},
		"zero.txt":           {Data: nil, ModTime: mod},
	}
}

// with returns an Option that replaces all Options with o.
func with(o http.Options) http.Option { return func(d *http.Options) { *d = o } }

// withPtr is with for an optional *Options; nil means the defaults.
func withPtr(o *http.Options) http.Option {
	if o == nil {
		return func(*http.Options) {}
	}
	return with(*o)
}

func dial(t *testing.T, opts idxtest.Options, o *http.Options) (*http.FS, *idxtest.Server) {
	t.Helper()
	return dialTree(t, tree(), opts, o)
}

// dialMem is dial for a test inside a [synctest] bubble: the server listens on
// an in-memory listener and the client dials it through a transport, so the
// bubble's clock can advance while a request is in flight.
func dialMem(t *testing.T, opts idxtest.Options, o *http.Options) (*http.FS, *idxtest.Server) {
	t.Helper()
	ln := memnet.NewListener()
	opts.Listener = ln
	srv := idxtest.New(tree(), opts)
	t.Cleanup(srv.Close)
	f, err := http.Dial(t.Context(), srv.URL+"/", withPtr(o), http.WithTransport(ln.Transport()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv
}

func dialTree(t *testing.T, fsys fstest.MapFS, opts idxtest.Options, o *http.Options) (*http.FS, *idxtest.Server) {
	t.Helper()
	srv := idxtest.New(fsys, opts)
	t.Cleanup(srv.Close)
	f, err := http.Dial(t.Context(), srv.URL+"/", withPtr(o))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv
}

var flavors = []struct {
	name string
	f    idxtest.Flavor
}{
	{"nginx json", idxtest.NginxJSON}, {"nginx xml", idxtest.NginxXML},
	{"nginx html", idxtest.NginxHTML}, {"nginx html rounded", idxtest.NginxHTMLRounded},
	{"apache table", idxtest.ApacheTable}, {"apache pre", idxtest.ApachePre},
	{"lighttpd", idxtest.Lighttpd}, {"generic", idxtest.Generic},
}

func TestReadDir_AllFlavors(t *testing.T) {
	t.Parallel()
	want := []string{"a b.txt", "big.bin", "c:d.txt", "docs", "empty", "q?x#y+z%41.txt", "résumé & co #1.pdf", "zero.txt"}
	for _, tc := range flavors {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, _ := dial(t, idxtest.Options{Flavor: tc.f}, nil)
			ents, err := f.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range ents {
				got = append(got, e.Name())
				if e.IsDir() != (e.Name() == "docs" || e.Name() == "empty") {
					t.Errorf("%s: IsDir = %v", e.Name(), e.IsDir())
				}
			}
			if !equalStrings(got, want) {
				t.Fatalf("names = %q, want %q", got, want)
			}
			sub, err := f.ReadDir("docs/deep")
			if err != nil || len(sub) != 1 || sub[0].Name() != "er" {
				t.Fatalf("ReadDir(docs/deep) = %v, %v", sub, err)
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFSTest(t *testing.T) {
	t.Parallel()
	// Flavors whose listings carry exact sizes and times; rounded HTML and
	// Apache (minute-precision, rounded sizes) cannot match Stat.
	for _, tc := range flavors[:3] {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			small := tree()
			delete(small, "big.bin") // TestFS makes many requests; keep it light
			f, _ := dialTree(t, small, idxtest.Options{Flavor: tc.f}, nil)
			if err := fstest.TestFS(f, "a b.txt", "docs/readme.txt", "docs/deep/er/x.bin", "c:d.txt", "q?x#y+z%41.txt", "résumé & co #1.pdf", "zero.txt", "empty"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStat(t *testing.T) {
	t.Parallel()
	f, srv := dial(t, idxtest.Options{}, nil)
	tests := []struct {
		name    string
		wantErr error
		dir     bool
		size    int64
	}{
		{name: ".", dir: true},
		{name: "docs", dir: true},
		{name: "docs/deep/er", dir: true},
		{name: "a b.txt", size: 12},
		{name: "docs/readme.txt", size: 5},
		{name: "zero.txt"},
		{name: "nope", wantErr: gofs.ErrNotExist},
		{name: "docs/nope.txt", wantErr: gofs.ErrNotExist},
		{name: "../x", wantErr: gofs.ErrInvalid},
		{name: "/abs", wantErr: gofs.ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fi, err := f.Stat(tc.name)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				var pe *gofs.PathError
				if !errors.As(err, &pe) {
					t.Errorf("err %T is not a *PathError", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fi.IsDir() != tc.dir || fi.Size() != tc.size {
				t.Errorf("IsDir=%v Size=%d, want %v %d", fi.IsDir(), fi.Size(), tc.dir, tc.size)
			}
			if !tc.dir && !fi.ModTime().Equal(mod) {
				t.Errorf("ModTime = %v, want %v", fi.ModTime(), mod)
			}
			if tc.dir && fi.Mode() != fs.ModeDir|0o555 {
				t.Errorf("Mode = %v", fi.Mode())
			}
		})
	}
	if n := srv.Count("HEAD"); n == 0 {
		t.Error("Stat made no HEAD requests")
	}
}

func TestStat_IdentityAndAttr(t *testing.T) {
	t.Parallel()
	f, _ := dial(t, idxtest.Options{}, nil)
	fi, err := f.Stat("a b.txt")
	if err != nil {
		t.Fatal(err)
	}
	id, ok := fi.(fs.IdentityInfo)
	if !ok {
		t.Fatal("FileInfo does not implement IdentityInfo")
	}
	if id.FileID() != "" || id.Version() == "" || id.Version()[0] != '"' {
		t.Errorf("FileID=%q Version=%q", id.FileID(), id.Version())
	}
	a, ok := fi.Sys().(*http.Attr)
	if !ok || !a.SizeExact || a.ETag != id.Version() || a.Format != http.FormatAuto {
		t.Errorf("Attr = %+v", fi.Sys())
	}
	tfi, err := fs.StatTyped(f, "a b.txt")
	if err != nil || tfi.FSType() != "http" {
		t.Errorf("StatTyped = %v, %v", tfi, err)
	}

	// Without ETag the version comes from Last-Modified and size.
	g, _ := dial(t, idxtest.Options{NoETag: true}, nil)
	gi, err := g.Stat("a b.txt")
	if err != nil {
		t.Fatal(err)
	}
	if v := fs.Version(gi); v == "" || gi.(fs.IdentityInfo).Version() == "" {
		t.Errorf("Version = %q", v)
	}
	// Entries from a listing keep their Attr.Format.
	ents, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if got := ents[0].(fs.FileInfo).Sys().(*http.Attr).Format; got != http.FormatJSON {
		t.Errorf("entry Format = %v, want json", got)
	}
}

func TestOpen_ReadAtSeekRead(t *testing.T) {
	t.Parallel()
	for _, ignore := range []bool{false, true} {
		name := "range"
		if ignore {
			name = "ignore range"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _ := dial(t, idxtest.Options{IgnoreRange: ignore}, &http.Options{MaxRangeBytes: 64 << 10, ReadAheadBytes: 4096})
			h, err := f.Open("big.bin")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = h.Close() }()
			want := content(bigSize)
			// Sequential read, via the read-ahead buffer.
			got, err := io.ReadAll(h)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("ReadAll: %d bytes, err %v", len(got), err)
			}
			ra := h.(io.ReaderAt)
			p := make([]byte, 30_000)
			n, err := ra.ReadAt(p, 0)
			if err != nil || n != len(p) || !bytes.Equal(p, want[:30_000]) {
				t.Fatalf("ReadAt(0): %d, %v", n, err)
			}
			if ignore {
				// httpx skips a short prefix when the server ignores Range.
				if n, err := ra.ReadAt(p[:10], 5); err != nil || !bytes.Equal(p[:n], want[5:15]) {
					t.Fatalf("ReadAt(5) = %d, %v", n, err)
				}
				return
			}
			n, err = ra.ReadAt(p, 60_000)
			if n != 10_000 || !errors.Is(err, io.EOF) || !bytes.Equal(p[:n], want[60_000:]) {
				t.Fatalf("ReadAt(tail) = %d, %v", n, err)
			}
			if n, err := ra.ReadAt(p, bigSize); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("ReadAt(end) = %d, %v", n, err)
			}
			sk := h.(io.Seeker)
			if pos, err := sk.Seek(-10, io.SeekEnd); err != nil || pos != bigSize-10 {
				t.Fatalf("Seek = %d, %v", pos, err)
			}
			tail, err := io.ReadAll(h)
			if err != nil || !bytes.Equal(tail, want[bigSize-10:]) {
				t.Fatalf("tail = %d, %v", len(tail), err)
			}
			if _, err := sk.Seek(-1, io.SeekStart); !errors.Is(err, gofs.ErrInvalid) {
				t.Errorf("Seek(-1) = %v", err)
			}
			if _, err := sk.Seek(0, 9); !errors.Is(err, gofs.ErrInvalid) {
				t.Errorf("Seek(whence 9) = %v", err)
			}
		})
	}
}

func TestFile_ConcurrentReadAt(t *testing.T) {
	t.Parallel()
	f, _ := dial(t, idxtest.Options{}, &http.Options{MaxRangeBytes: 1000})
	h, err := f.OpenContext(t.Context(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	want := content(bigSize)
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := make([]byte, 5000)
			off := int64(i * 3000)
			n, err := h.ReadAtContext(t.Context(), p, off)
			if err != nil || n != len(p) || !bytes.Equal(p, want[off:off+5000]) {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d concurrent reads failed", bad.Load())
	}
}

func TestFile_ChangedWhileReading(t *testing.T) {
	t.Parallel()
	var changed atomic.Bool
	f, _ := dial(t, idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
		if r.Method == gohttp.MethodGet && r.Header.Get("Range") != "" && changed.Load() {
			gohttp.Error(w, "changed", gohttp.StatusPreconditionFailed)
			return true
		}
		return false
	}}, nil)
	h, err := f.Open("a b.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	changed.Store(true)
	if _, err := h.(io.ReaderAt).ReadAt(make([]byte, 4), 0); !errors.Is(err, http.ErrChanged) {
		t.Fatalf("err = %v, want ErrChanged", err)
	}
}

func TestOpen_DirectoryFile(t *testing.T) {
	t.Parallel()
	f, _ := dial(t, idxtest.Options{}, nil)
	h, err := f.OpenContext(t.Context(), "docs")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ReadContext(t.Context(), make([]byte, 1)); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Read on dir = %v", err)
	}
	if _, err := h.ReadAtContext(t.Context(), make([]byte, 1), 0); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadAt on dir = %v", err)
	}
	if _, err := h.SeekContext(t.Context(), 0, 0); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Seek on dir = %v", err)
	}
	first, err := h.ReadDirContext(t.Context(), 1)
	if err != nil || len(first) != 1 || first[0].Name() != "deep" {
		t.Fatalf("ReadDir(1) = %v, %v", first, err)
	}
	rest, err := h.ReadDirContext(t.Context(), 5)
	if err != nil || len(rest) != 1 || rest[0].Name() != "readme.txt" {
		t.Fatalf("ReadDir(5) = %v, %v", rest, err)
	}
	if _, err := h.ReadDirContext(t.Context(), 1); !errors.Is(err, io.EOF) {
		t.Errorf("ReadDir at end = %v, want EOF", err)
	}
	all, err := h.ReadDirContext(t.Context(), -1)
	if err != nil || len(all) != 0 {
		t.Errorf("ReadDir(-1) at end = %v, %v", all, err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("second Close = %v", err)
	}
	if _, err := h.ReadDirContext(t.Context(), 1); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("ReadDir after Close = %v", err)
	}

	file, err := f.OpenContext(t.Context(), "a b.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.ReadDirContext(t.Context(), 1); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadDir on file = %v", err)
	}
	_ = file.Close()
	if _, err := file.Stat(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after Close = %v", err)
	}
	if _, err := file.ReadContext(t.Context(), make([]byte, 1)); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Read after Close = %v", err)
	}
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	f, _ := dial(t, idxtest.Options{}, &http.Options{MaxRangeBytes: 30_000})
	got, err := f.ReadFile("big.bin")
	if err != nil || !bytes.Equal(got, content(bigSize)) {
		t.Fatalf("ReadFile: %d bytes, %v", len(got), err)
	}
	got, err = f.ReadFile("zero.txt")
	if err != nil || len(got) != 0 {
		t.Fatalf("ReadFile(zero) = %q, %v", got, err)
	}
	if _, err := f.ReadFile("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Fatalf("ReadFile(nope) = %v", err)
	}
	if _, err := f.ReadFile("docs"); err == nil {
		t.Fatal("ReadFile on a directory succeeded")
	}
}

// TestReadFileMaxReadFile is the L2 regression: ReadFile refuses a file over
// MaxReadFile before reading any of it, and accepts one at the limit.
func TestReadFileMaxReadFile(t *testing.T) {
	t.Parallel()
	f, srv := dial(t, idxtest.Options{}, &http.Options{MaxReadFile: bigSize - 1})
	before := srv.Count("GET /big.bin")
	if _, err := f.ReadFile("big.bin"); !errors.Is(err, gofs.ErrInvalid) || !strings.Contains(err.Error(), "MaxReadFile") {
		t.Fatalf("ReadFile over the limit = %v, want ErrInvalid naming MaxReadFile", err)
	}
	if n := srv.Count("GET /big.bin") - before; n != 0 {
		t.Errorf("%d GET requests for the body of a refused file", n)
	}
	if got, err := f.ReadFile("docs/readme.txt"); err != nil || string(got) != "hello" {
		t.Errorf("small file: %q, %v", got, err)
	}
	f, _ = dial(t, idxtest.Options{}, &http.Options{MaxReadFile: bigSize})
	if got, err := f.ReadFile("big.bin"); err != nil || len(got) != bigSize {
		t.Errorf("file at the limit: %d bytes, %v", len(got), err)
	}
	if _, err := http.Dial(t.Context(), srv.URL+"/", http.WithMaxReadFile(-1)); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("negative MaxReadFile: %v", err)
	}
	if _, err := fs.Open(t.Context(), srv.URL+"/?maxreadfile=5"); err != nil {
		t.Errorf("maxreadfile from a URL: %v", err)
	}
}

func TestSub(t *testing.T) {
	t.Parallel()
	f, _ := dial(t, idxtest.Options{}, nil)
	sub, err := f.Sub("docs")
	if err != nil {
		t.Fatal(err)
	}
	b, err := gofs.ReadFile(sub, "readme.txt")
	if err != nil || string(b) != "hello" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	ents, err := gofs.ReadDir(sub, ".")
	if err != nil || len(ents) != 2 {
		t.Fatalf("ReadDir = %v, %v", ents, err)
	}
	if _, err := f.Sub("../x"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Sub(../x) = %v", err)
	}
	if same, err := f.Sub("."); err != nil || same.(*http.FS).Type() != "http" {
		t.Errorf("Sub(.) = %v, %v", same, err)
	}
	if err := sub.(*http.FS).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat("a b.txt"); err != nil {
		t.Errorf("closing a Sub view closed the parent: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat("a b.txt"); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after Close = %v", err)
	}
	if _, err := sub.(*http.FS).ReadDir("."); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("view after Close = %v", err)
	}
}

func TestContextCancelled(t *testing.T) {
	t.Parallel()
	f, srv := dial(t, idxtest.Options{}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	before := len(srv.Requests())
	if _, err := f.StatContext(ctx, "a b.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("StatContext = %v", err)
	}
	if _, err := f.ReadDirContext(ctx, "."); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadDirContext = %v", err)
	}
	if _, err := f.OpenContext(ctx, "a b.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("OpenContext = %v", err)
	}
	if _, err := f.ReadFileContext(ctx, "a b.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadFileContext = %v", err)
	}
	if got := len(srv.Requests()); got != before {
		t.Errorf("cancelled calls sent %d requests", got-before)
	}
	h, err := f.OpenContext(t.Context(), "a b.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ReadAtContext(ctx, make([]byte, 1), 0); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadAtContext = %v", err)
	}
	if _, err := h.SeekContext(ctx, 0, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("SeekContext = %v", err)
	}

}

// TestContextDeadlineInFlight: a context that expires while the request is in
// flight interrupts it. The bubble's clock makes the 50ms exact and keeps a
// loaded runner from changing what the deadline covers.
func TestContextDeadlineInFlight(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		slow, _ := dialMem(t, idxtest.Options{Intercept: func(_ gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.Method == gohttp.MethodGet && r.URL.Path == "/docs/" {
				select {
				case <-block:
				case <-r.Context().Done():
				}
				return true
			}
			return false
		}}, nil)
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		defer close(block)
		start := time.Now()
		if _, err := slow.ReadDirContext(ctx, "docs"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("in-flight ReadDirContext = %v", err)
		}
		if d := time.Since(start); d != 50*time.Millisecond {
			t.Errorf("ReadDirContext returned after %v, want 50ms", d)
		}
	})
}

func TestRegistry(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{Flavor: idxtest.NginxHTML})
	t.Cleanup(srv.Close)
	fsys, err := fs.Open(t.Context(), srv.URL+"/docs?format=html&tz=UTC&maxentries=50")
	if err != nil {
		t.Fatal(err)
	}
	if fsys.Type() != "http" {
		t.Errorf("Type = %q", fsys.Type())
	}
	b, err := fsys.ReadFileContext(t.Context(), "readme.txt")
	if err != nil || string(b) != "hello" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	for _, uri := range []string{srv.URL + "/?bogus=1", srv.URL + "/?format=yaml", srv.URL + "/?tz=Mars/Base", srv.URL + "/?maxentries=-1"} {
		if _, err := fs.Open(t.Context(), uri); err == nil {
			t.Errorf("Open(%q) succeeded", uri)
		}
	}
	kinds := fs.Kinds()
	var have int
	for _, k := range kinds {
		if k == "http" || k == "https" {
			have++
		}
	}
	if have != 2 {
		t.Errorf("Kinds = %v, want http and https", kinds)
	}
}

func TestDial_Errors(t *testing.T) {
	t.Parallel()
	denied := idxtest.New(tree(), idxtest.Options{Flavor: idxtest.NoListing})
	t.Cleanup(denied.Close)
	spa := idxtest.New(tree(), idxtest.Options{Intercept: func(w gohttp.ResponseWriter, _ *gohttp.Request) bool {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><title>app</title></head><body><div id=root></div></body></html>`)
		return true
	}})
	t.Cleanup(spa.Close)
	plain := idxtest.New(tree(), idxtest.Options{})
	t.Cleanup(plain.Close)
	tests := []struct {
		name string
		url  string
		opts *http.Options
		want error
	}{
		{"scheme", "ftp://h/", nil, gofs.ErrInvalid},
		{"no host", "http:///x/", nil, gofs.ErrInvalid},
		{"unknown query parameter", plain.URL + "/?nope=1", nil, urlopt.ErrUnknown},
		{"bad options", plain.URL + "/", &http.Options{MaxEntries: -1}, gofs.ErrInvalid},
		{"listing disabled", denied.URL + "/", nil, gofs.ErrPermission},
		{"not found", plain.URL + "/nope/", nil, gofs.ErrNotExist},
		{"a file", plain.URL + "/a%20b.txt", nil, http.ErrNotListing},
		{"spa", spa.URL + "/", nil, http.ErrNotListing},
		{"too many entries", plain.URL + "/", &http.Options{MaxEntries: 2}, http.ErrTooManyEntries},
		{"listing too large", plain.URL + "/", &http.Options{MaxListingBytes: 20}, http.ErrListingTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := http.Dial(t.Context(), tc.url, withPtr(tc.opts))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	// A directory URL without the slash is accepted through the redirect.
	if f, err := http.Dial(t.Context(), plain.URL+"/docs"); err != nil {
		t.Errorf("Dial without slash: %v", err)
	} else if ents, err := f.ReadDir("."); err != nil || len(ents) != 2 {
		t.Errorf("ReadDir = %v, %v", ents, err)
	}
}

func TestListing_Negotiation(t *testing.T) {
	t.Parallel()
	t.Run("accept header", func(t *testing.T) {
		t.Parallel()
		var accept atomic.Value
		f, _ := dial(t, idxtest.Options{Intercept: func(_ gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.Method == gohttp.MethodGet && r.URL.Path == "/docs/" {
				accept.Store(r.Header.Get("Accept"))
			}
			return false
		}}, nil)
		if _, err := f.ReadDir("docs"); err != nil {
			t.Fatal(err)
		}
		if got, _ := accept.Load().(string); got != "application/json, text/xml;q=0.9, text/html;q=0.8" {
			t.Errorf("Accept = %q", got)
		}
	})
	t.Run("text/plain is sniffed", func(t *testing.T) {
		t.Parallel()
		for _, fl := range []idxtest.Flavor{idxtest.NginxJSON, idxtest.NginxXML, idxtest.NginxHTML} {
			f, _ := dial(t, idxtest.Options{Flavor: fl, ListingContentType: "text/plain"}, nil)
			if ents, err := f.ReadDir("docs"); err != nil || len(ents) != 2 {
				t.Errorf("flavor %d: %v, %v", fl, ents, err)
			}
		}
	})
	t.Run("forced format", func(t *testing.T) {
		t.Parallel()
		f, _ := dial(t, idxtest.Options{Flavor: idxtest.NginxXML}, &http.Options{Format: http.FormatXML})
		if _, err := f.ReadDir("docs"); err != nil {
			t.Fatal(err)
		}
		g, _ := dial(t, idxtest.Options{Flavor: idxtest.NginxJSON}, &http.Options{Format: http.FormatJSON})
		if _, err := g.ReadDir("docs"); err != nil {
			t.Fatal(err)
		}
		srv := idxtest.New(tree(), idxtest.Options{Flavor: idxtest.NginxXML})
		t.Cleanup(srv.Close)
		if _, err := http.Dial(t.Context(), srv.URL+"/", with(http.Options{Format: http.FormatJSON})); err == nil {
			t.Error("forcing json on an xml server succeeded")
		}
	})
	t.Run("probe json query", func(t *testing.T) {
		t.Parallel()
		var probed atomic.Int32
		f, _ := dial(t, idxtest.Options{Flavor: idxtest.Lighttpd, Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.URL.RawQuery == "json" {
				probed.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `[{"name":"only-json","type":"file","size":3,"mtime":1704276000}]`)
				return true
			}
			return false
		}}, &http.Options{ProbeJSONQuery: true})
		ents, err := f.ReadDir("docs")
		if err != nil || len(ents) != 1 || ents[0].Name() != "only-json" {
			t.Fatalf("ReadDir = %v, %v", ents, err)
		}
		if probed.Load() == 0 {
			t.Error("no ?json request was made")
		}
	})
	t.Run("other entries hidden", func(t *testing.T) {
		t.Parallel()
		f, _ := dial(t, idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.Method == gohttp.MethodGet && r.URL.Path == "/docs/" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `[{"name":"pipe","type":"other"},{"name":"f","type":"file","size":1}]`)
				return true
			}
			return false
		}}, nil)
		ents, err := f.ReadDir("docs")
		if err != nil || len(ents) != 1 || ents[0].Name() != "f" {
			t.Fatalf("ReadDir = %v, %v", ents, err)
		}
	})
}

func TestStat_ServerQuirks(t *testing.T) {
	t.Parallel()
	t.Run("HEAD not allowed", func(t *testing.T) {
		t.Parallel()
		f, _ := dial(t, idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.Method == gohttp.MethodHead && r.URL.Path != "/" {
				gohttp.Error(w, "no", gohttp.StatusMethodNotAllowed)
				return true
			}
			return false
		}}, nil)
		fi, err := f.Stat("big.bin")
		if err != nil || fi.Size() != bigSize {
			t.Fatalf("Stat = %v, %v", fi, err)
		}
		di, err := f.Stat("docs")
		if err != nil || !di.IsDir() {
			t.Fatalf("Stat(docs) = %v, %v", di, err)
		}
		if _, err := f.Stat("nope"); !errors.Is(err, gofs.ErrNotExist) {
			t.Fatalf("Stat(nope) = %v", err)
		}
	})
	t.Run("server ignores Range on the size probe", func(t *testing.T) {
		t.Parallel()
		f, _ := dial(t, idxtest.Options{IgnoreRange: true, Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.Method == gohttp.MethodHead && r.URL.Path != "/" {
				gohttp.Error(w, "no", gohttp.StatusNotImplemented)
				return true
			}
			return false
		}}, nil)
		fi, err := f.Stat("a b.txt")
		if err != nil || fi.Size() != 12 {
			t.Fatalf("Stat = %v, %v", fi, err)
		}
	})
	t.Run("html file next to listing-like response", func(t *testing.T) {
		t.Parallel()
		// A server answering 200 text/html for a name, and 404 for name/,
		// serves a file.
		f, _ := dial(t, idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.URL.Path == "/page.html" {
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Content-Length", "7")
				return true
			}
			return false
		}}, nil)
		fi, err := f.Stat("page.html")
		if err != nil || fi.IsDir() || fi.Size() != 7 {
			t.Fatalf("Stat = %v, %v", fi, err)
		}
	})
	t.Run("forbidden", func(t *testing.T) {
		t.Parallel()
		f, _ := dial(t, idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.URL.Path == "/secret" {
				gohttp.Error(w, "no", gohttp.StatusForbidden)
				return true
			}
			return false
		}}, nil)
		if _, err := f.Stat("secret"); !errors.Is(err, gofs.ErrPermission) {
			t.Fatalf("Stat = %v", err)
		}
		var he *http.Error
		_, err := f.Stat("secret")
		if !errors.As(err, &he) || he.Status != 403 {
			t.Fatalf("errors.As(*http.Error) failed: %v", err)
		}
	})
}

func TestReaderAdapter(t *testing.T) {
	t.Parallel()
	f, _ := dial(t, idxtest.Options{}, nil)
	h, err := f.OpenContext(t.Context(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	var buf bytes.Buffer
	n, err := io.Copy(&buf, fs.NewReader(t.Context(), h))
	if err != nil || n != bigSize || !bytes.Equal(buf.Bytes(), content(bigSize)) {
		t.Fatalf("Copy = %d, %v", n, err)
	}
}

func TestReadAt_RangeIgnoredFarOffset(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"huge.bin": {Data: make([]byte, 3<<20), ModTime: mod}}
	f, _ := dialTree(t, fsys, idxtest.Options{IgnoreRange: true}, nil)
	h, err := f.Open("huge.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	if _, err := h.(io.ReaderAt).ReadAt(make([]byte, 10), 2<<20); !errors.Is(err, http.ErrRangeUnsupported) {
		t.Fatalf("err = %v, want ErrRangeUnsupported", err)
	}
}

// nginx behind a port mapping redirects "dir" to a URL without the port. The
// client refuses that redirect and still recognizes the directory.
func TestStat_DirectoryRedirectToOtherOrigin(t *testing.T) {
	t.Parallel()
	f, _ := dial(t, idxtest.Options{Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
		if r.URL.Path == "/docs" {
			gohttp.Redirect(w, r, "http://example.invalid/docs/", gohttp.StatusMovedPermanently)
			return true
		}
		return false
	}}, nil)
	fi, err := f.Stat("docs")
	if err != nil || !fi.IsDir() {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	if _, err := f.Stat("a b.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestStatMissing(t *testing.T) {
	t.Parallel()
	entry := func(t *testing.T, ents []fs.DirEntry, name string) fs.DirEntry {
		t.Helper()
		for _, e := range ents {
			if e.Name() == name {
				return e
			}
		}
		t.Fatalf("no entry %q", name)
		return nil
	}
	t.Run("off by default", func(t *testing.T) {
		t.Parallel()
		f, srv := dial(t, idxtest.Options{Flavor: idxtest.Generic}, nil)
		ents, err := f.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		fi, err := entry(t, ents, "a b.txt").Info()
		if err != nil || fi.Size() != 0 || fi.Sys().(*http.Attr).SizeExact {
			t.Fatalf("Info = %v, %v", fi, err)
		}
		if n := srv.Count("HEAD"); n != 0 {
			t.Errorf("%d HEAD requests", n)
		}
	})
	t.Run("lazy, once, cached", func(t *testing.T) {
		t.Parallel()
		f, srv := dial(t, idxtest.Options{Flavor: idxtest.Generic}, &http.Options{StatMissing: true})
		ents, err := f.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		if n := srv.Count("HEAD"); n != 0 {
			t.Fatalf("ReadDir made %d HEAD requests", n)
		}
		e := entry(t, ents, "a b.txt")
		for range 3 {
			fi, err := e.Info()
			if err != nil || fi.Size() != 12 || !fi.Sys().(*http.Attr).SizeExact || fi.Sys().(*http.Attr).ETag == "" {
				t.Fatalf("Info = %v, %v", fi, err)
			}
		}
		if n := srv.Count("HEAD /a%20b.txt"); n != 1 {
			t.Errorf("%d HEADs for the file, want 1", n)
		}
		// Directories and untouched files cost nothing.
		if !entry(t, ents, "docs").IsDir() {
			t.Error("docs is not a directory")
		}
		if _, err := entry(t, ents, "docs").Info(); err != nil {
			t.Fatal(err)
		}
		if n := srv.Count("HEAD"); n != 1 {
			t.Errorf("%d HEAD requests in total, want 1", n)
		}
	})
	t.Run("fs.EntryInfoContext cancels the HEAD", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f, _ := dialMem(t, idxtest.Options{Flavor: idxtest.Generic, Intercept: func(_ gohttp.ResponseWriter, r *gohttp.Request) bool {
				if r.Method != gohttp.MethodHead {
					return false
				}
				// Answer only after the client gives up, or much later
				// if it never does.
				select {
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
				}
				return false
			}}, &http.Options{StatMissing: true})
			ents, err := f.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err = fs.EntryInfoContext(ctx, entry(t, ents, "zero.txt"))
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("EntryInfoContext = %v; want context.DeadlineExceeded", err)
			}
			if d := time.Since(start); d != 50*time.Millisecond {
				t.Errorf("EntryInfoContext returned after %v; want 50ms, the HEAD was not cancelled", d)
			}
		})
	})
	t.Run("context and retry after failure", func(t *testing.T) {
		t.Parallel()
		var fail atomic.Bool
		fail.Store(true)
		f, _ := dial(t, idxtest.Options{Flavor: idxtest.Generic, Intercept: func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.Method == gohttp.MethodHead && r.URL.Path == "/zero.txt" && fail.Load() {
				gohttp.Error(w, "gone", gohttp.StatusForbidden)
				return true
			}
			return false
		}}, &http.Options{StatMissing: true})
		ents, err := f.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		e := entry(t, ents, "zero.txt")
		lazy := e.(interface {
			InfoContext(context.Context) (fs.FileInfo, error)
		})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := lazy.InfoContext(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled InfoContext = %v", err)
		}
		if _, err := e.Info(); !errors.Is(err, gofs.ErrPermission) {
			t.Errorf("Info = %v, want ErrPermission", err)
		}
		fail.Store(false)
		if fi, err := e.Info(); err != nil || fi.Size() != 0 || !fi.Sys().(*http.Attr).SizeExact {
			t.Errorf("retry Info = %v, %v", fi, err)
		}
	})
}

func TestReadAheadCapped(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)
	if _, err := http.Dial(t.Context(), srv.URL+"/", with(http.Options{ReadAheadBytes: 1 << 40})); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	if _, err := fs.Open(t.Context(), srv.URL+"/?readahead=1099511627776"); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("Open err = %v, want ErrInvalid", err)
	}
}

// TestStatMissingSingleFlight is the L6 regression: Info calls for one entry
// share a single HEAD, and a caller waiting on it leaves when its own context
// ends instead of waiting for the network.
func TestStatMissingSingleFlight(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var heads atomic.Int32
		f, _ := dialMem(t, idxtest.Options{Flavor: idxtest.Generic, Intercept: func(_ gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.Method == gohttp.MethodHead && r.URL.Path == "/zero.txt" {
				if heads.Add(1) == 1 {
					close(entered)
				}
				<-release
			}
			return false
		}}, &http.Options{StatMissing: true})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(closeRelease) // runs before the server closes, so a failure cannot hang it
		ents, err := f.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		var lazy interface {
			InfoContext(context.Context) (fs.FileInfo, error)
		}
		for _, e := range ents {
			if e.Name() == "zero.txt" {
				lazy = e.(interface {
					InfoContext(context.Context) (fs.FileInfo, error)
				})
			}
		}
		if lazy == nil {
			t.Fatal("no zero.txt entry")
		}

		type result struct {
			fi  fs.FileInfo
			err error
		}
		leader := make(chan result, 1)
		go func() {
			fi, err := lazy.InfoContext(context.Background())
			leader <- result{fi, err}
		}()
		<-entered

		// A waiter with a short deadline returns on time.
		short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		waiter := make(chan error, 1)
		go func() {
			_, err := lazy.InfoContext(short)
			waiter <- err
		}()
		select {
		case err := <-waiter:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("waiter error = %v, want context.DeadlineExceeded", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("waiter still blocked after its context expired")
		}

		// A patient waiter shares the leader's HEAD.
		patient := make(chan result, 1)
		go func() {
			fi, err := lazy.InfoContext(context.Background())
			patient <- result{fi, err}
		}()
		synctest.Wait() // the waiter is blocked on the leader
		closeRelease()
		for name, ch := range map[string]chan result{"leader": leader, "patient waiter": patient} {
			r := <-ch
			if r.err != nil || r.fi == nil || !r.fi.Sys().(*http.Attr).SizeExact {
				t.Errorf("%s: Info = %v, %v", name, r.fi, r.err)
			}
		}
		if n := heads.Load(); n != 1 {
			t.Errorf("%d HEAD requests, want 1", n)
		}
	})
}

// TestStatMissingLeaderCancelDoesNotFailWaiters: when the caller that runs the
// HEAD gives up, a waiting caller with a live context fetches on its own.
func TestStatMissingLeaderCancelDoesNotFailWaiters(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		var heads atomic.Int32
		f, _ := dialMem(t, idxtest.Options{Flavor: idxtest.Generic, Intercept: func(_ gohttp.ResponseWriter, r *gohttp.Request) bool {
			if r.Method == gohttp.MethodHead && r.URL.Path == "/zero.txt" && heads.Add(1) == 1 {
				close(entered)
				<-r.Context().Done() // the first HEAD hangs until its caller cancels
				return true
			}
			return false
		}}, &http.Options{StatMissing: true})
		ents, err := f.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		var e fs.DirEntry
		for _, x := range ents {
			if x.Name() == "zero.txt" {
				e = x
			}
		}
		lazy := e.(interface {
			InfoContext(context.Context) (fs.FileInfo, error)
		})
		leaderCtx, cancelLeader := context.WithCancel(t.Context())
		leaderErr := make(chan error, 1)
		go func() {
			_, err := lazy.InfoContext(leaderCtx)
			leaderErr <- err
		}()
		<-entered
		waiter := make(chan error, 1)
		go func() {
			_, err := lazy.InfoContext(t.Context())
			waiter <- err
		}()
		synctest.Wait() // the waiter is blocked on the leader
		cancelLeader()
		if err := <-leaderErr; !errors.Is(err, context.Canceled) {
			t.Errorf("leader error = %v, want context.Canceled", err)
		}
		if err := <-waiter; err != nil {
			t.Errorf("waiter error = %v, want success after retrying", err)
		}
	})
}
