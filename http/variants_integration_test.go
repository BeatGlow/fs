//go:build integration

package http_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	gofs "io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
)

// The servers behind these variants come from test/integration/httpvariants
// (make http-variants-up). They serve the same tree, written by mktree.sh:
//
//	big.bin (5 MiB of 'A'), big.bin.sha256, hello.txt, with space.txt,
//	ünïcödé.txt, dir/{a.txt,b.txt,sub/deep.txt}, empty/
//
// Each test skips a variant whose URL variable is empty.

// variantNames are the names every variant lists at its root.
var variantNames = []string{"big.bin", "big.bin.sha256", "dir", "empty", "hello.txt", "with space.txt", "ünïcödé.txt"}

// variantFileSizes are the exact sizes of the root's files.
var variantFileSizes = map[string]int64{
	"big.bin":        5 << 20,
	"big.bin.sha256": 65,
	"hello.txt":      13,
	"with space.txt": 7,
	"ünïcödé.txt":    8,
}

type listingVariant struct {
	name string
	env  string

	// format is the listing syntax the server answers with.
	format http.Format

	// listedExact reports whether the root listing gives the file's exact
	// size.
	listedExact func(name string) bool

	// noRange is set for a server that ignores Range requests.
	noRange bool

	// fsTest runs fstest.TestFS on dir/. It is off where the listing's
	// modification times cannot equal Stat's: nginx's HTML page rounds to the
	// minute and lighttpd's has no zone.
	fsTest bool
}

var listingVariants = []listingVariant{
	{
		name: "nginx exact_size off", env: "HTTP_TEST_NGINX_INEXACT_URL", format: http.FormatHTML,
		// nginx prints bytes below 1 KiB and a rounded "5M" above.
		listedExact: func(name string) bool { return name != "big.bin" },
	},
	{
		name: "caddy browse", env: "HTTP_TEST_CADDY_URL", format: http.FormatJSON,
		listedExact: func(string) bool { return true },
		fsTest:      true,
	},
	{
		name: "python http.server", env: "HTTP_TEST_PYTHON_URL", format: http.FormatHTML,
		// The page has names only.
		listedExact: func(string) bool { return false },
		noRange:     true, fsTest: true,
	},
	{
		name: "lighttpd dir-listing", env: "HTTP_TEST_LIGHTTPD_URL", format: http.FormatHTML,
		// "12.0B" style sizes (1.4.69).
		listedExact: func(string) bool { return false },
	},
	{
		name: "lighttpd 1.4.85 dir-listing", env: "HTTP_TEST_LIGHTTPD_NEW_URL", format: http.FormatHTML,
		// data-value has the byte count. The container runs in UTC, so the
		// listing's times are Stat's.
		listedExact: func(string) bool { return true },
		fsTest:      true,
	},
	{
		name: "openlitespeed autoindex", env: "HTTP_TEST_LITESPEED_URL", format: http.FormatHTML,
		// 1.9 puts each file's length in the row's data-sort.
		listedExact: func(string) bool { return true },
		fsTest:      true,
	},
}

func forEachVariant(t *testing.T, fn func(t *testing.T, v listingVariant)) {
	t.Helper()
	for _, v := range listingVariants {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()
			serverURL(t, v.env) // skips
			fn(t, v)
		})
	}
}

func TestIntegration_Variants_ReadDirRoot(t *testing.T) {
	t.Parallel()
	forEachVariant(t, func(t *testing.T, v listingVariant) {
		f := dialEnv(t, v.env, nil)
		ents, err := f.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range ents {
			got = append(got, e.Name())
			wantDir := e.Name() == "dir" || e.Name() == "empty"
			if e.IsDir() != wantDir {
				t.Errorf("%s: IsDir = %v, want %v", e.Name(), e.IsDir(), wantDir)
			}
			if wantDir {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				t.Errorf("%s: Info: %v", e.Name(), err)
				continue
			}
			a := fi.Sys().(*http.Attr)
			if a.Format != v.format {
				t.Errorf("%s: Format = %v, want %v", e.Name(), a.Format, v.format)
			}
			if want := v.listedExact(e.Name()); a.SizeExact != want {
				t.Errorf("%s: SizeExact = %v, want %v (size %d)", e.Name(), a.SizeExact, want, fi.Size())
			}
			if a.SizeExact && fi.Size() != variantFileSizes[e.Name()] {
				t.Errorf("%s: Size = %d, want %d", e.Name(), fi.Size(), variantFileSizes[e.Name()])
			}
		}
		if !sameSet(got, variantNames) {
			t.Fatalf("names = %q, want %q", got, variantNames)
		}
	})
}

// With StatMissing, DirEntry.Info asks the server for what the listing left
// out, so every size is exact, whatever the server's page shows.
func TestIntegration_Variants_StatMissingGivesExactSizes(t *testing.T) {
	t.Parallel()
	forEachVariant(t, func(t *testing.T, v listingVariant) {
		f := dialEnv(t, v.env, &http.Options{StatMissing: true})
		ents, err := f.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				t.Errorf("%s: Info: %v", e.Name(), err)
				continue
			}
			if want := variantFileSizes[e.Name()]; fi.Size() != want {
				t.Errorf("%s: Size = %d, want %d", e.Name(), fi.Size(), want)
			}
		}
	})
}

// Stat is exact on every server: it never reports a rounded size. The
// package asks with a HEAD request, whatever the listing shows.
func TestIntegration_Variants_StatAndRead(t *testing.T) {
	t.Parallel()
	forEachVariant(t, func(t *testing.T, v listingVariant) {
		f := dialEnv(t, v.env, nil)
		for name, want := range variantFileSizes {
			fi, err := f.Stat(name)
			if err != nil {
				t.Errorf("Stat(%q): %v", name, err)
				continue
			}
			a := fi.Sys().(*http.Attr)
			if fi.Size() != want || !a.SizeExact || fi.IsDir() {
				t.Errorf("Stat(%q) = size %d exact %v dir %v, want exact size %d", name, fi.Size(), a.SizeExact, fi.IsDir(), want)
			}
			if fs.Version(fi) == "" {
				t.Errorf("Stat(%q): empty Version", name)
			}
		}
		di, err := f.Stat("dir")
		if err != nil || !di.IsDir() {
			t.Fatalf("Stat(dir) = %v, %v", di, err)
		}
		if _, err := f.Stat("nope"); !errors.Is(err, gofs.ErrNotExist) {
			t.Fatalf("Stat(nope) = %v, want ErrNotExist", err)
		}

		for name, want := range map[string]string{
			"hello.txt":        "hello, world\n",
			"with space.txt":   "spaced\n",
			"ünïcödé.txt":      "unicode\n",
			"dir/sub/deep.txt": "deep\n",
		} {
			b, err := f.ReadFile(name)
			if err != nil || string(b) != want {
				t.Errorf("ReadFile(%q) = %q, %v, want %q", name, b, err, want)
			}
		}
		sub, err := f.ReadDir("empty")
		if err != nil || len(sub) != 0 {
			t.Fatalf("ReadDir(empty) = %v, %v", sub, err)
		}
		deep, err := f.ReadDir("dir")
		if err != nil || len(deep) != 3 {
			t.Fatalf("ReadDir(dir) = %v, %v, want a.txt, b.txt, sub", deep, err)
		}
	})
}

func TestIntegration_Variants_BigFileChecksum(t *testing.T) {
	t.Parallel()
	forEachVariant(t, func(t *testing.T, v listingVariant) {
		f := dialEnv(t, v.env, &http.Options{MaxRangeBytes: 1 << 20})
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

		if v.noRange {
			// A server that ignores Range serves the first megabyte and
			// then ErrRangeUnsupported, per the package documentation.
			p := make([]byte, 4096)
			if _, err := h.ReadAtContext(t.Context(), p, 0); err != nil {
				t.Fatalf("ReadAt(0) = %v", err)
			}
			if _, err := h.ReadAtContext(t.Context(), p, 2<<20); !errors.Is(err, http.ErrRangeUnsupported) {
				t.Fatalf("ReadAt(2 MiB) = %v, want ErrRangeUnsupported", err)
			}
			return
		}

		sum := sha256.New()
		n, err := io.Copy(sum, fs.NewReader(t.Context(), h))
		if err != nil || n != 5<<20 {
			t.Fatalf("Copy = %d, %v", n, err)
		}
		if got := hex.EncodeToString(sum.Sum(nil)); got != wantHex {
			t.Fatalf("sha256 = %s, want %s", got, wantHex)
		}
	})
}

func TestIntegration_Variants_FSTest(t *testing.T) {
	t.Parallel()
	forEachVariant(t, func(t *testing.T, v listingVariant) {
		if !v.fsTest {
			t.Skip("listing times cannot equal Stat's on this server")
		}
		f := dialEnv(t, v.env, &http.Options{StatMissing: true})
		sub, err := f.Sub("dir")
		if err != nil {
			t.Fatal(err)
		}
		if err := fstest.TestFS(sub, "a.txt", "b.txt", "sub/deep.txt"); err != nil {
			t.Fatal(err)
		}
	})
}
