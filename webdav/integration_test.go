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
	"io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/webdav"
)

const bigSize = 5 << 20

func serverURL(t *testing.T, env string) string {
	t.Helper()
	u := os.Getenv(env)
	if u == "" {
		t.Skipf("%s is not set; see test/integration/README.md", env)
	}
	return u
}

func dial(t *testing.T, env string, o *webdav.Options, extra ...pfs.OpenOption) *webdav.FS {
	t.Helper()
	f, err := webdav.Dial(context.Background(), serverURL(t, env), append([]pfs.OpenOption{use(o)}, extra...)...)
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
	if err != nil || fi.Size() != 13 || fi.IsDir() || pfs.Version(fi) == "" {
		t.Errorf("Stat = %v %v", fi, err)
	}
	// Apache answers a slash-less collection with a 301.
	d, err := f.Stat("dir")
	if err != nil || !d.IsDir() {
		t.Errorf("Stat(dir) = %v %v", d, err)
	}
	if _, err := f.Stat("nope"); !errors.Is(err, fs.ErrNotExist) {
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
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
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
	if _, err := io.Copy(h, pfs.NewReader(context.Background(), file.(pfs.File))); err != nil {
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
	for i := 0; i < 50; i++ {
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
			off := int64(i * 50000)
			if n, err := file.(io.ReaderAt).ReadAt(p, off); err != nil || !bytes.Equal(p[:n], bytes.Repeat([]byte("A"), n)) {
				t.Errorf("reader %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func TestApacheAuth(t *testing.T) {
	for _, env := range []string{"WEBDAV_TEST_AUTH_URL", "WEBDAV_TEST_DIGEST_URL"} {
		t.Run(env, func(t *testing.T) {
			var attempts []int
			prov := pfs.CredentialsFunc(func(_ context.Context, r pfs.CredentialRequest) (pfs.Credentials, error) {
				attempts = append(attempts, r.Attempt)
				return pfs.Credentials{Username: "test", Password: "test"}, nil
			})
			f := dial(t, env, &webdav.Options{AllowInsecureAuth: true}, pfs.WithCredentials(prov))
			for i := 0; i < 3; i++ {
				if b, err := f.ReadFile("hello.txt"); err != nil || string(b) != "hello, world\n" {
					t.Fatalf("ReadFile = %q %v", b, err)
				}
			}
			if fmt.Sprint(attempts) != "[1]" {
				t.Errorf("attempts = %v, want [1]", attempts)
			}
			bad := pfs.StaticCredentials(pfs.Credentials{Username: "test", Password: "wrong"})
			_, err := webdav.Dial(context.Background(), serverURL(t, env), use(&webdav.Options{AllowInsecureAuth: true}), pfs.WithCredentials(bad))
			if !errors.Is(err, fs.ErrPermission) {
				t.Errorf("wrong password: %v", err)
			}
		})
	}
}

func TestApacheOpenViaRegistry(t *testing.T) {
	u := strings.Replace(serverURL(t, "WEBDAV_TEST_URL"), "http://", "webdav://", 1)
	f, err := pfs.Open(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.(*webdav.FS).Close() }()
	if b, err := f.ReadFileContext(context.Background(), "hello.txt"); err != nil || string(b) != "hello, world\n" {
		t.Errorf("ReadFile = %q %v", b, err)
	}
}

// use turns an Options struct into an Option, for tests that set several fields.
func use(o *webdav.Options) pfs.OpenOption {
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
