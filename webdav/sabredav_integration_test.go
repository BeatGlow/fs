//go:build integration

package webdav_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	gofs "io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/webdav"
)

// The SabreDAV container (test/integration/sabredav) answers PROPFIND
// differently from Apache mod_dav: other namespace prefixes, another
// getlastmodified layout, no getcontentlength on collections, and hrefs
// encoded its own way. These tests run the checks of integration_test.go
// against it. WEBDAV_TEST_SABRE_URL points at its /dav/ collection and
// WEBDAV_TEST_SABRE_AUTH_URL at /dav-auth/ (Basic, test:test).
const (
	sabreURL     = "WEBDAV_TEST_SABRE_URL"
	sabreAuthURL = "WEBDAV_TEST_SABRE_AUTH_URL"
)

// weirdNames are the files under weird/ whose names need percent-encoding in
// a URL. Each holds its own path relative to weird/, and a newline.
var weirdNames = []string{
	"a b.txt",
	"hash#tag.txt",
	"100%.txt",
	"plus+amp&eq=.txt",
	"quo'te.txt",
	"q?mark.txt",
	"ünï dir/x.txt",
}

func TestSabreReadFile(t *testing.T) {
	t.Parallel()
	f := dial(t, sabreURL, nil)
	tests := []struct {
		name string
		path string
		want string
	}{
		{"ascii", "hello.txt", "hello, world\n"},
		{"unicode", "ünïcödé.txt", "unicode\n"},
		{"nested", "dir/sub/deep.txt", "deep\n"},
	}
	for _, n := range weirdNames {
		tests = append(tests, struct{ name, path, want string }{"weird " + n, "weird/" + n, n + "\n"})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, err := f.ReadFile(tc.path)
			if err != nil || string(b) != tc.want {
				t.Errorf("ReadFile(%q) = %q, %v; want %q", tc.path, b, err, tc.want)
			}
		})
	}
}

func TestSabreStat(t *testing.T) {
	t.Parallel()
	f := dial(t, sabreURL, nil)
	tests := []struct {
		name    string
		path    string
		dir     bool
		size    int64 // checked for files only
		wantErr error
	}{
		{name: "file", path: "hello.txt", size: 13},
		{name: "big", path: "big.bin", size: bigSize},
		{name: "root", path: ".", dir: true},
		{name: "dir", path: "dir", dir: true},
		{name: "empty dir", path: "empty", dir: true},
		{name: "nested dir", path: "dir/sub", dir: true},
		{name: "missing", path: "nope", wantErr: gofs.ErrNotExist},
		{name: "missing below dir", path: "dir/nope.txt", wantErr: gofs.ErrNotExist},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fi, err := f.Stat(tc.path)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Stat(%q) error = %v, want %v", tc.path, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fi.IsDir() != tc.dir {
				t.Errorf("IsDir = %v, want %v", fi.IsDir(), tc.dir)
			}
			if tc.dir {
				return
			}
			if fi.Size() != tc.size {
				t.Errorf("Size = %d, want %d", fi.Size(), tc.size)
			}
			if fs.Version(fi) == "" {
				t.Error("no version (ETag)")
			}
			if mt := fi.ModTime(); mt.Year() < 2020 || time.Until(mt) > 24*time.Hour {
				t.Errorf("ModTime = %v, want a past time", mt)
			}
		})
	}
}

func TestSabreReadDir(t *testing.T) {
	t.Parallel()
	f := dial(t, sabreURL, nil)
	tests := []struct {
		name string
		path string
		want []string
	}{
		{"root", ".", []string{"big.bin", "big.bin.sha256", "dir", "empty", "hello.txt", "many", "weird", "ünïcödé.txt"}},
		{"dir", "dir", []string{"a.txt", "b.txt", "sub"}},
		{"empty", "empty", nil},
		{"weird", "weird", []string{"100%.txt", "a b.txt", "hash#tag.txt", "plus+amp&eq=.txt", "q?mark.txt", "quo'te.txt", "ünï dir"}},
		{"weird subdir", "weird/ünï dir", []string{"x.txt"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ents, err := f.ReadDir(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]string, len(ents))
			for i, e := range ents {
				got[i] = e.Name()
			}
			if strings.Join(got, "/") != strings.Join(tc.want, "/") {
				t.Errorf("ReadDir(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func TestSabreTestFS(t *testing.T) {
	t.Parallel()
	f := dial(t, sabreURL, nil)
	tests := []struct {
		name     string
		sub      string
		expected []string
	}{
		{"dir", "dir", []string{"a.txt", "b.txt", "sub/deep.txt"}},
		{"weird", "weird", []string{"a b.txt", "hash#tag.txt", "100%.txt", "plus+amp&eq=.txt", "quo'te.txt", "ünï dir/x.txt"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sub, err := f.Sub(tc.sub)
			if err != nil {
				t.Fatal(err)
			}
			if err := fstest.TestFS(sub, tc.expected...); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSabreMany(t *testing.T) {
	t.Parallel()
	f := dial(t, sabreURL, nil)
	ents, err := f.ReadDir("many")
	if err != nil || len(ents) != 1500 {
		t.Fatalf("many: %d entries, %v", len(ents), err)
	}
	if ents[0].Name() != "f0000" || ents[1499].Name() != "f1499" {
		t.Errorf("first/last = %s %s", ents[0].Name(), ents[1499].Name())
	}
}

func TestSabreWalk(t *testing.T) {
	t.Parallel()
	f := dial(t, sabreURL, nil)
	sub, err := f.Sub("weird")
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
	want := "100%.txt,a b.txt,hash#tag.txt,plus+amp&eq=.txt,q?mark.txt,quo'te.txt,ünï dir/x.txt"
	if err != nil || strings.Join(files, ",") != want {
		t.Errorf("walk = %q, %v; want %q", files, err, want)
	}
}

func TestSabreBigChecksum(t *testing.T) {
	t.Parallel()
	f := dial(t, sabreURL, &webdav.Options{MaxRangeBytes: 1 << 20, ReadAheadBytes: 256 << 10})
	want := bigHash(t, f)
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if fi, _ := file.Stat(); fi.Size() != bigSize {
		t.Fatalf("size = %d", fi.Size())
	}

	// Sequential Read, kept for comparing ReadAt below.
	var all bytes.Buffer
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(h, &all), file); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("Read checksum %s, want %s", got, want)
	}

	ra := file.(io.ReaderAt)
	for _, off := range []int64{0, 1, 4095, 256<<10 - 1, 1 << 20, 3<<20 + 17, bigSize - 4096} {
		p := make([]byte, 4096)
		n, err := ra.ReadAt(p, off)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt(%d): %v", off, err)
		}
		if !bytes.Equal(p[:n], all.Bytes()[off:off+int64(n)]) {
			t.Errorf("ReadAt(%d) differs from the sequential read", off)
		}
	}
	one := make([]byte, bigSize)
	if n, err := ra.ReadAt(one, 0); err != nil || n != bigSize {
		t.Fatalf("ReadAt whole file = %d %v", n, err)
	}
	if !bytes.Equal(one, all.Bytes()) {
		t.Error("ReadAt over the whole file differs from the sequential read")
	}
	if n, err := ra.ReadAt(make([]byte, 100), bigSize-10); !errors.Is(err, io.EOF) || n != 10 {
		t.Errorf("tail = %d %v", n, err)
	}
	if n, err := ra.ReadAt(make([]byte, 10), bigSize+100); !errors.Is(err, io.EOF) || n != 0 {
		t.Errorf("beyond EOF = %d %v", n, err)
	}
}

func TestSabreAuth(t *testing.T) {
	t.Parallel()
	var attempts []int
	prov := fs.CredentialsFunc(func(_ context.Context, r fs.CredentialRequest) (fs.Credentials, error) {
		attempts = append(attempts, r.Attempt)
		return fs.Credentials{Username: "test", Password: "test"}, nil
	})
	f := dial(t, sabreAuthURL, &webdav.Options{AllowInsecureAuth: true}, fs.WithCredentials(prov))
	for range 3 {
		if b, err := f.ReadFile("hello.txt"); err != nil || string(b) != "hello, world\n" {
			t.Fatalf("ReadFile = %q %v", b, err)
		}
	}
	if len(attempts) != 1 || attempts[0] != 1 {
		t.Errorf("attempts = %v, want [1]", attempts)
	}

	bad := fs.StaticCredentials(fs.Credentials{Username: "test", Password: "wrong"})
	_, err := webdav.Dial(context.Background(), serverURL(t, sabreAuthURL), use(&webdav.Options{AllowInsecureAuth: true}), fs.WithCredentials(bad))
	if !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("wrong password: %v", err)
	}
}

// The server does not offer sync-collection (its file system backend has no
// sync tokens), so Changes reports that and leaves the caller to list.
func TestSabreChangesUnsupported(t *testing.T) {
	t.Parallel()
	f := dial(t, sabreURL, nil)
	if _, err := f.Changes(context.Background(), ".", ""); !errors.Is(err, webdav.ErrSyncUnsupported) {
		t.Errorf("err = %v, want ErrSyncUnsupported", err)
	}
}
