//go:build integration

package webdav_test

import (
	"bytes"
	"context"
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
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/webdav"
)

const (
	bigSize = 5 << 20

	// readers is the number of concurrent readers in
	// TestApacheConcurrentReaders.
	readers = 200

	sparseSize = 2 << 30
	sparseTail = "END-OF-SPARSE-2G"
)

func serverURL(t *testing.T, env string) string {
	t.Helper()
	u := os.Getenv(env)
	if u == "" {
		t.Skipf("%s is not set; see test/integration/README.md", env)
	}
	return u
}

func dial(t *testing.T, env string, o *webdav.Options, extra ...fs.OpenOption) *webdav.FS {
	t.Helper()
	f, err := webdav.Dial(context.Background(), serverURL(t, env), append([]fs.OpenOption{use(o)}, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestApacheBasics(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", nil)
	b, err := f.ReadFile("hello.txt")
	if err != nil || string(b) != "hello, world\n" {
		t.Fatalf("hello.txt = %q, %v", b, err)
	}
	fi, err := f.Stat("hello.txt")
	if err != nil || fi.Size() != 13 || fi.IsDir() || fs.Version(fi) == "" {
		t.Errorf("Stat = %v %v", fi, err)
	}
	// Apache answers a slash-less collection with a 301.
	d, err := f.Stat("dir")
	if err != nil || !d.IsDir() {
		t.Errorf("Stat(dir) = %v %v", d, err)
	}
	if _, err := f.Stat("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if b, err := f.ReadFile("ünïcödé.txt"); err != nil || string(b) != "unicode\n" {
		t.Errorf("unicode = %q %v", b, err)
	}
	if ents, err := f.ReadDir("empty"); err != nil || len(ents) != 0 {
		t.Errorf("empty = %v %v", ents, err)
	}
}

func TestApacheTestFS(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", nil)
	sub, err := f.Sub("dir")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "a.txt", "b.txt", "sub/deep.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestApacheMany(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", nil)
	ents, err := f.ReadDir("many")
	if err != nil || len(ents) != 1500 {
		t.Fatalf("many: %d entries, %v", len(ents), err)
	}
	if ents[0].Name() != "f0000" || ents[1499].Name() != "f1499" {
		t.Errorf("first/last = %s %s", ents[0].Name(), ents[1499].Name())
	}
}

func TestApacheWalk(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", nil)
	sub, err := f.Sub("dir")
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	err = gofs.WalkDir(sub, ".", func(p string, d gofs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	if err != nil || strings.Join(files, ",") != "a.txt,b.txt,sub/deep.txt" {
		t.Errorf("walk = %v, %v", files, err)
	}
}

func bigHash(t *testing.T, f *webdav.FS) string {
	t.Helper()
	b, err := f.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(b))[0]
}

func TestApacheBigChecksum(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", &webdav.Options{MaxRangeBytes: 1 << 20, ReadAheadBytes: 256 << 10})
	want := bigHash(t, f)
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if fi, _ := file.Stat(); fi.Size() != bigSize {
		t.Fatalf("size = %d", fi.Size())
	}
	// Sequential Read.
	h := sha256.New()
	if _, err := io.Copy(h, fs.NewReader(context.Background(), file.(fs.File))); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("Read checksum %s, want %s", got, want)
	}
	// One ReadAt over the whole file, split by MaxRangeBytes.
	all := make([]byte, bigSize)
	if n, err := file.(io.ReaderAt).ReadAt(all, 0); err != nil || n != bigSize {
		t.Fatalf("ReadAt = %d %v", n, err)
	}
	sum := sha256.Sum256(all)
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("ReadAt checksum %s, want %s", got, want)
	}
	if n, err := file.(io.ReaderAt).ReadAt(make([]byte, 100), bigSize-10); !errors.Is(err, io.EOF) || n != 10 {
		t.Errorf("tail = %d %v", n, err)
	}
	if n, err := file.(io.ReaderAt).ReadAt(make([]byte, 10), bigSize+100); !errors.Is(err, io.EOF) || n != 0 {
		t.Errorf("beyond EOF = %d %v", n, err)
	}
}

func TestApacheConcurrentReaders(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", nil)
	var wg sync.WaitGroup
	// Readers beyond MaxOpenFiles or MaxInFlight queue for a slot.
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			file, err := f.Open("big.bin")
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = file.Close() }()
			p := make([]byte, 4096)
			off := int64(i * 25000)
			if n, err := file.(io.ReaderAt).ReadAt(p, off); err != nil || !bytes.Equal(p[:n], bytes.Repeat([]byte("A"), n)) {
				t.Errorf("reader %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

// TestApacheLarge lists a directory of 100000 files with one PROPFIND.
//
// Apache answers about 450 bytes per entry (href, resourcetype, length, date
// and etag, in the DAV: and lp1 forms), so the reply is about 45 MB. That is
// over the default MaxResponseBytes of 32 MiB, and the collection itself is
// response number 100001, over the default MaxEntries of 100000. The defaults
// refuse this listing by design; the test raises both limits.
func TestApacheLarge(t *testing.T) {
	const n = 100000
	f := dial(t, "WEBDAV_TEST_URL", nil,
		webdav.WithListingLimits(256<<20, n+10, 0),
		webdav.WithTimeouts(0, 0, 2*time.Minute, 0))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ents, err := f.ReadDirContext(ctx, "large")
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != n {
		t.Fatalf("large: %d entries, want %d", len(ents), n)
	}
	if first, last := ents[0].Name(), ents[n-1].Name(); first != "f000000" || last != "f099999" {
		t.Errorf("first/last = %s %s", first, last)
	}
	for _, i := range []int{0, 1, 12345, n - 1} {
		want := fmt.Sprintf("f%06d", i)
		if ents[i].Name() != want || ents[i].IsDir() {
			t.Errorf("entry %d = %s dir=%v, want %s", i, ents[i].Name(), ents[i].IsDir(), want)
		}
	}
	if b, err := f.ReadFileContext(ctx, "large/f099999"); err != nil || string(b) != "f099999" {
		t.Errorf("large/f099999 = %q %v", b, err)
	}
}

// TestApacheNames checks names that need escaping in URLs and XML.
func TestApacheNames(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", nil)
	ents, err := f.ReadDir("names")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	want := []string{"100%.txt", "a+b.txt", "c#d.txt", "sub %+# dir", "with space.txt", "ñandú 日本.txt"}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("names = %q, want %q", got, want)
	}
	for _, e := range ents {
		if e.Name() == "sub %+# dir" && !e.IsDir() {
			t.Errorf("%s is not a directory", e.Name())
		}
	}

	files := []struct {
		name, content string
	}{
		{"100%.txt", "percent\n"},
		{"a+b.txt", "plus\n"},
		{"c#d.txt", "hash\n"},
		{"with space.txt", "space\n"},
		{"ñandú 日本.txt", "non-ascii\n"},
		{"sub %+# dir/inner.txt", "inner\n"},
	}
	for _, tc := range files {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := "names/" + tc.name
			fi, err := f.Stat(p)
			if err != nil || fi.IsDir() || fi.Size() != int64(len(tc.content)) {
				t.Errorf("Stat = %v, %v", fi, err)
			}
			if b, err := f.ReadFile(p); err != nil || string(b) != tc.content {
				t.Errorf("ReadFile = %q, %v", b, err)
			}
			file, err := f.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			if b, err := io.ReadAll(file); err != nil || string(b) != tc.content {
				t.Errorf("Open+Read = %q, %v", b, err)
			}
		})
	}
}

// TestApacheSparse reads the ends of a 2 GiB sparse file. It never reads the
// whole file.
func TestApacheSparse(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", nil)
	file, err := f.Open("sparse2g.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	fi, err := file.Stat()
	if err != nil || fi.Size() != sparseSize {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	ra := file.(io.ReaderAt)
	tail := make([]byte, len(sparseTail))
	if n, err := ra.ReadAt(tail, sparseSize-int64(len(sparseTail))); n != len(tail) || (err != nil && !errors.Is(err, io.EOF)) || string(tail) != sparseTail {
		t.Errorf("tail = %q, %d, %v", tail, n, err)
	}
	before := make([]byte, 8)
	if n, err := ra.ReadAt(before, sparseSize-int64(len(sparseTail))-int64(len(before))); n != len(before) || err != nil || !bytes.Equal(before, make([]byte, len(before))) {
		t.Errorf("before tail = %v, %d, %v", before, n, err)
	}
}

func TestApacheAuth(t *testing.T) {
	for _, env := range []string{"WEBDAV_TEST_AUTH_URL", "WEBDAV_TEST_DIGEST_URL"} {
		t.Run(env, func(t *testing.T) {
			var attempts []int
			prov := fs.CredentialsFunc(func(_ context.Context, r fs.CredentialRequest) (fs.Credentials, error) {
				attempts = append(attempts, r.Attempt)
				return fs.Credentials{Username: "test", Password: "test"}, nil
			})
			f := dial(t, env, &webdav.Options{AllowInsecureAuth: true}, fs.WithCredentials(prov))
			for i := 0; i < 3; i++ {
				if b, err := f.ReadFile("hello.txt"); err != nil || string(b) != "hello, world\n" {
					t.Fatalf("ReadFile = %q %v", b, err)
				}
			}
			if fmt.Sprint(attempts) != "[1]" {
				t.Errorf("attempts = %v, want [1]", attempts)
			}
			bad := fs.StaticCredentials(fs.Credentials{Username: "test", Password: "wrong"})
			_, err := webdav.Dial(context.Background(), serverURL(t, env), use(&webdav.Options{AllowInsecureAuth: true}), fs.WithCredentials(bad))
			if !errors.Is(err, gofs.ErrPermission) {
				t.Errorf("wrong password: %v", err)
			}
		})
	}
}

func TestApacheOpenViaRegistry(t *testing.T) {
	u := strings.Replace(serverURL(t, "WEBDAV_TEST_URL"), "http://", "webdav://", 1)
	f, err := fs.Open(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.(*webdav.FS).Close() }()
	if b, err := f.ReadFileContext(context.Background(), "hello.txt"); err != nil || string(b) != "hello, world\n" {
		t.Errorf("ReadFile = %q %v", b, err)
	}
}

// use turns an Options struct into an Option, for tests that set several fields.
func use(o *webdav.Options) fs.OpenOption {
	if o == nil {
		return webdav.Option(func(*webdav.Options) {})
	}
	c := *o
	return webdav.Option(func(d *webdav.Options) { *d = c })
}

// Apache mod_dav does not implement sync-collection, so Changes must report
// that and leave the caller to list.
func TestApacheChangesUnsupported(t *testing.T) {
	f := dial(t, "WEBDAV_TEST_URL", nil)
	if _, err := f.Changes(context.Background(), ".", ""); !errors.Is(err, webdav.ErrSyncUnsupported) {
		t.Errorf("err = %v, want ErrSyncUnsupported", err)
	}
}
