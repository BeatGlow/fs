//go:build integration

package http_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	pfs "github.com/beatglow/fs"
	"github.com/beatglow/fs/http"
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

var rootNames = []string{"big.bin", "big.bin.sha256", "dir", "empty", "hello.txt", "link", "many", "ünïcödé.txt"}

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
			if !sameSet(got, want) {
				t.Fatalf("names = %q, want %q", got, want)
			}
			for _, e := range ents {
				wantDir := e.Name() == "dir" || e.Name() == "empty" || e.Name() == "many"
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
			if v := pfs.Version(fi); v == "" {
				t.Error("empty Version")
			}
			di, err := f.Stat("dir")
			if err != nil || !di.IsDir() {
				t.Fatalf("Stat(dir) = %v, %v", di, err)
			}
			if _, err := f.Stat("nope"); !errors.Is(err, iofs.ErrNotExist) {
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
	n, err := io.Copy(sum, pfs.NewReader(t.Context(), h))
	if err != nil || n != 5<<20 {
		t.Fatalf("Copy = %d, %v", n, err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != wantHex {
		t.Fatalf("sha256 = %s, want %s", got, wantHex)
	}

	// Concurrent ReadAt from many goroutines at scattered offsets.
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := make([]byte, 64<<10)
			off := int64(i) * 70_001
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
	fsys, err := pfs.Open(t.Context(), serverURL(t, "HTTP_TEST_APACHE_URL")+"?format=html&tz=UTC")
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
		a := e.(pfs.FileInfo).Sys().(*http.Attr)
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
