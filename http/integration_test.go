//go:build integration

package http_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
)

// Server URLs come from the environment; see test/integration/README.md.
func serverURL(t *testing.T, env string) string {
	t.Helper()
	u := os.Getenv(env)
	if u == "" {
		t.Skipf("%s not set", env)
	}
	return u
}

func dialEnv(t *testing.T, env string, o *http.Options) *http.FS {
	t.Helper()
	f, err := http.Dial(t.Context(), serverURL(t, env), withPtr(o))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

var nginxEnvs = []string{"HTTP_TEST_NGINX_JSON_URL", "HTTP_TEST_NGINX_XML_URL", "HTTP_TEST_NGINX_HTML_URL"}

// concurrentReaders is the number of goroutines reading one open file at once.
const concurrentReaders = 200

var rootNames = []string{"big.bin", "big.bin.sha256", "dir", "empty", "hello.txt", "large", "link", "many", "names", "ünïcödé.txt"}

func TestIntegration_ReadDirRoot(t *testing.T) {
	for _, env := range append(nginxEnvs, "HTTP_TEST_APACHE_URL") {
		t.Run(env, func(t *testing.T) {
			f := dialEnv(t, env, nil)
			ents, err := f.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range ents {
				got = append(got, e.Name())
			}
			// "escape" is type "other" in JSON and XML and hidden there; the
			// HTML pages cannot tell and list it as a file.
			want := append([]string(nil), rootNames...)
			if strings.HasSuffix(env, "HTML_URL") {
				want = append(want, "escape")
			}
			// Only the Apache tree has the sparse 2 GiB file.
			if env == "HTTP_TEST_APACHE_URL" {
				want = append(want, "sparse2g.bin")
			}
			if !sameSet(got, want) {
				t.Fatalf("names = %q, want %q", got, want)
			}
			for _, e := range ents {
				wantDir := slices.Contains([]string{"dir", "empty", "many", "large", "names"}, e.Name())
				if e.IsDir() != wantDir {
					t.Errorf("%s: IsDir = %v", e.Name(), e.IsDir())
				}
			}
		})
	}
}

func sameSet(a, b []string) bool {
	m := map[string]int{}
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		m[s]--
	}
	for _, n := range m {
		if n != 0 {
			return false
		}
	}
	return true
}

func TestIntegration_StatAndRead(t *testing.T) {
	for _, env := range append(nginxEnvs, "HTTP_TEST_APACHE_URL") {
		t.Run(env, func(t *testing.T) {
			f := dialEnv(t, env, nil)
			fi, err := f.Stat("hello.txt")
			if err != nil || fi.Size() != 13 || fi.IsDir() {
				t.Fatalf("Stat(hello.txt) = %v, %v", fi, err)
			}
			if v := fs.Version(fi); v == "" {
				t.Error("empty Version")
			}
			di, err := f.Stat("dir")
			if err != nil || !di.IsDir() {
				t.Fatalf("Stat(dir) = %v, %v", di, err)
			}
			if _, err := f.Stat("nope"); !errors.Is(err, gofs.ErrNotExist) {
				t.Fatalf("Stat(nope) = %v", err)
			}
			b, err := f.ReadFile("hello.txt")
			if err != nil || string(b) != "hello, world\n" {
				t.Fatalf("ReadFile = %q, %v", b, err)
			}
			u, err := f.ReadFile("ünïcödé.txt")
			if err != nil || string(u) != "unicode\n" {
				t.Fatalf("ReadFile(unicode) = %q, %v", u, err)
			}
			deep, err := f.ReadFile("dir/sub/deep.txt")
			if err != nil || len(deep) == 0 {
				t.Fatalf("ReadFile(deep) = %q, %v", deep, err)
			}
			sub, err := f.ReadDir("empty")
			if err != nil || len(sub) != 0 {
				t.Fatalf("ReadDir(empty) = %v, %v", sub, err)
			}
		})
	}
}

func TestIntegration_BigFileChecksum(t *testing.T) {
	f := dialEnv(t, "HTTP_TEST_NGINX_JSON_URL", &http.Options{MaxRangeBytes: 1 << 20})
	want, err := f.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatal(err)
	}
	wantHex := strings.Fields(string(want))[0]
	h, err := f.OpenContext(t.Context(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	sum := sha256.New()
	n, err := io.Copy(sum, fs.NewReader(t.Context(), h))
	if err != nil || n != 5<<20 {
		t.Fatalf("Copy = %d, %v", n, err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != wantHex {
		t.Fatalf("sha256 = %s, want %s", got, wantHex)
	}

	// Concurrent ReadAt from many goroutines at scattered offsets.
	var wg sync.WaitGroup
	errs := make(chan error, concurrentReaders)
	for i := range concurrentReaders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := make([]byte, 64<<10)
			// Scattered offsets, wrapped to stay inside the 5 MiB file.
			off := int64(i) * 70_001 % (5<<20 - 64<<10)
			n, err := h.ReadAtContext(t.Context(), p, off)
			if err != nil || n != len(p) || !bytes.Equal(p, bytes.Repeat([]byte{'A'}, len(p))) {
				errs <- fmt.Errorf("reader %d: n=%d: %w", i, n, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestIntegration_ManyFiles(t *testing.T) {
	for _, env := range append(nginxEnvs, "HTTP_TEST_APACHE_URL") {
		t.Run(env, func(t *testing.T) {
			f := dialEnv(t, env, nil)
			ents, err := f.ReadDir("many")
			if err != nil {
				t.Fatal(err)
			}
			if len(ents) != 1500 {
				t.Fatalf("len = %d, want 1500", len(ents))
			}
			if ents[0].Name() != "f0000" || ents[1499].Name() != "f1499" {
				t.Errorf("first %q last %q", ents[0].Name(), ents[1499].Name())
			}
		})
	}
	t.Run("limit", func(t *testing.T) {
		_, err := http.Dial(t.Context(), serverURL(t, "HTTP_TEST_NGINX_JSON_URL")+"many/", http.WithListingLimits(0, 100))
		if !errors.Is(err, http.ErrTooManyEntries) {
			t.Fatalf("err = %v, want ErrTooManyEntries", err)
		}
	})
}

func TestIntegration_Symlink(t *testing.T) {
	f := dialEnv(t, "HTTP_TEST_NGINX_JSON_URL", nil)
	b, err := f.ReadFile("link")
	if err != nil || string(b) != "hello, world\n" {
		t.Fatalf("ReadFile(link) = %q, %v", b, err)
	}
}

func TestIntegration_FSTest(t *testing.T) {
	// The HTML pages show minute-precision times, which cannot equal Stat's.
	for _, env := range nginxEnvs[:2] {
		t.Run(env, func(t *testing.T) {
			f := dialEnv(t, env, nil)
			sub, err := f.Sub("dir")
			if err != nil {
				t.Fatal(err)
			}
			if err := fstest.TestFS(sub, "a.txt", "b.txt", "sub/deep.txt"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIntegration_Registry(t *testing.T) {
	fsys, err := fs.Open(t.Context(), serverURL(t, "HTTP_TEST_APACHE_URL")+"?format=html&tz=UTC")
	if err != nil {
		t.Fatal(err)
	}
	b, err := fsys.ReadFileContext(t.Context(), "hello.txt")
	if err != nil || string(b) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
}

func TestIntegration_ApacheAttr(t *testing.T) {
	f := dialEnv(t, "HTTP_TEST_APACHE_URL", nil)
	ents, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		a := e.(fs.FileInfo).Sys().(*http.Attr)
		if e.Name() == "big.bin" && a.SizeExact {
			t.Errorf("big.bin shows 5.0M and must not be exact: %+v", a)
		}
		if e.Name() == "hello.txt" && !a.SizeExact {
			t.Errorf("hello.txt size is exact: %+v", a)
		}
		if a.Format != http.FormatHTML {
			t.Errorf("%s: Format = %v", e.Name(), a.Format)
		}
	}
	fi, err := f.Stat("big.bin")
	if err != nil || fi.Size() != 5<<20 || !fi.Sys().(*http.Attr).SizeExact {
		t.Fatalf("Stat(big.bin) = %v, %v", fi, err)
	}
}

// apacheListingBytes raises MaxListingBytes for the Apache tree. Its 100000 rows
// carry an icon and a table cell each, which comes to more than the 16 MiB
// default. MaxEntries stays at the default: 100000 entries are at the cap,
// not over it.
const apacheListingBytes = 64 << 20

func TestIntegration_LargeListing(t *testing.T) {
	tests := []struct {
		env  string
		n    int
		opts http.Options
	}{
		{"HTTP_TEST_NGINX_JSON_URL", 50000, http.Options{}},
		{"HTTP_TEST_NGINX_XML_URL", 50000, http.Options{}},
		{"HTTP_TEST_NGINX_HTML_URL", 50000, http.Options{}},
		{"HTTP_TEST_APACHE_URL", 100000, http.Options{MaxListingBytes: apacheListingBytes}},
	}
	for _, tt := range tests {
		t.Run(tt.env, func(t *testing.T) {
			f := dialEnv(t, tt.env, &tt.opts)
			ents, err := f.ReadDir("large")
			if err != nil {
				t.Fatal(err)
			}
			if len(ents) != tt.n {
				t.Fatalf("len = %d, want %d", len(ents), tt.n)
			}
			for i, e := range ents {
				if want := fmt.Sprintf("f%06d", i); e.Name() != want {
					t.Fatalf("entry %d = %q, want %q", i, e.Name(), want)
				}
				if e.IsDir() {
					t.Fatalf("%s: IsDir", e.Name())
				}
			}
			for _, name := range []string{ents[0].Name(), ents[len(ents)-1].Name()} {
				b, err := f.ReadFile("large/" + name)
				if err != nil || string(b) != name {
					t.Errorf("ReadFile(%s) = %q, %v", name, b, err)
				}
			}
		})
	}

	t.Run("one over the entry limit", func(t *testing.T) {
		f := dialEnv(t, "HTTP_TEST_NGINX_JSON_URL", &http.Options{MaxEntries: 49999})
		_, err := f.ReadDir("large")
		if !errors.Is(err, http.ErrTooManyEntries) {
			t.Fatalf("err = %v, want ErrTooManyEntries", err)
		}
	})
}

func TestIntegration_SpecialNames(t *testing.T) {
	const subDir = "sub %+# dir"
	files := map[string]string{
		"100%.txt":       "percent\n",
		"a+b.txt":        "plus\n",
		"c#d.txt":        "hash\n",
		"with space.txt": "space\n",
		"ñandú 日本.txt":   "non-ascii\n",
	}
	wantNames := []string{subDir}
	for name := range files {
		wantNames = append(wantNames, name)
	}
	for _, env := range append(nginxEnvs, "HTTP_TEST_APACHE_URL") {
		t.Run(env, func(t *testing.T) {
			t.Parallel()
			f := dialEnv(t, env, nil)
			ents, err := f.ReadDir("names")
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range ents {
				got = append(got, e.Name())
				if e.IsDir() != (e.Name() == subDir) {
					t.Errorf("%q: IsDir = %v", e.Name(), e.IsDir())
				}
			}
			if !sameSet(got, wantNames) {
				t.Fatalf("names = %q, want %q", got, wantNames)
			}
			for name, want := range files {
				b, err := f.ReadFile("names/" + name)
				if err != nil || string(b) != want {
					t.Errorf("ReadFile(%q) = %q, %v, want %q", name, b, err, want)
				}
			}
			b, err := f.ReadFile("names/" + subDir + "/inner.txt")
			if err != nil || string(b) != "inner\n" {
				t.Errorf("ReadFile(inner) = %q, %v", b, err)
			}
			inner, err := f.ReadDir("names/" + subDir)
			if err != nil || len(inner) != 1 || inner[0].Name() != "inner.txt" {
				t.Errorf("ReadDir(%q) = %v, %v", subDir, inner, err)
			}
		})
	}
}

func TestIntegration_Sparse2G(t *testing.T) {
	const (
		size = 2147483648
		tail = "END-OF-SPARSE-2G"
	)
	f := dialEnv(t, "HTTP_TEST_APACHE_URL", nil)
	fi, err := f.Stat("sparse2g.bin")
	if err != nil || fi.Size() != size {
		t.Fatalf("Stat = %v, %v, want size %d", fi, err, int64(size))
	}
	h, err := f.OpenContext(t.Context(), "sparse2g.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	p := make([]byte, len(tail))
	n, err := h.ReadAtContext(t.Context(), p, size-int64(len(tail)))
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	if string(p[:n]) != tail {
		t.Fatalf("tail = %q, want %q", p[:n], tail)
	}
	// The start is zeros, read through a different range.
	z := make([]byte, 16)
	if n, err := h.ReadAtContext(t.Context(), z, 1<<30); err != nil || n != len(z) || !bytes.Equal(z, make([]byte, 16)) {
		t.Fatalf("middle = %d, %v, %v", n, err, z)
	}
}
