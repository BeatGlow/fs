//go:build integration

package sftp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	pfs "personal/fs"
	"personal/fs/sftp"
)

// The tests run against the OpenSSH container of test/integration/sftp
// (make sftp-up) and are skipped unless its environment variables are set:
//
//	SFTP_TEST_ADDR         host:port of sshd
//	SFTP_TEST_USER         login name
//	SFTP_TEST_PASSWORD     the user's password
//	SFTP_TEST_KEY          private key file the user accepts
//	SFTP_TEST_KNOWN_HOSTS  known_hosts file with the server's host key
//	SFTP_TEST_ROOT         directory on the server that holds the test tree
const bigSize = 5 << 20

type env struct {
	addr, user, password, key, knownHosts, root string
}

func testEnv(t *testing.T) env {
	t.Helper()
	e := env{
		addr:       os.Getenv("SFTP_TEST_ADDR"),
		user:       os.Getenv("SFTP_TEST_USER"),
		password:   os.Getenv("SFTP_TEST_PASSWORD"),
		key:        os.Getenv("SFTP_TEST_KEY"),
		knownHosts: os.Getenv("SFTP_TEST_KNOWN_HOSTS"),
		root:       os.Getenv("SFTP_TEST_ROOT"),
	}
	if e.addr == "" || e.user == "" || e.root == "" {
		t.Skip("SFTP_TEST_ADDR, SFTP_TEST_USER and SFTP_TEST_ROOT are not set (see test/integration/sftp)")
	}
	return e
}

// url returns the sftp URL of the test tree, or of sub below it, with no
// password in it.
func (e env) url(sub string) string {
	return (&url.URL{Scheme: "sftp", User: url.User(e.user), Host: e.addr, Path: strings.TrimSuffix(e.root, "/") + "/" + sub}).String()
}

// dialKey logs in with the key and the strict host key check.
func dialKey(t *testing.T, sub string, opts ...pfs.OpenOption) *sftp.FS {
	t.Helper()
	e := testEnv(t)
	if e.key == "" || e.knownHosts == "" {
		t.Skip("SFTP_TEST_KEY and SFTP_TEST_KNOWN_HOSTS are not set")
	}
	all := append([]pfs.OpenOption{sftp.WithKeyFiles(e.key), sftp.WithKnownHosts(e.knownHosts), sftp.WithAgent(sftp.AgentOff)}, opts...)
	f, err := sftp.Dial(t.Context(), e.url(sub), all...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestIntegrationKeyLogin(t *testing.T) {
	f := dialKey(t, "")
	if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
}

func TestIntegrationPasswordLogin(t *testing.T) {
	e := testEnv(t)
	if e.password == "" || e.knownHosts == "" {
		t.Skip("SFTP_TEST_PASSWORD and SFTP_TEST_KNOWN_HOSTS are not set")
	}
	prov := pfs.StaticCredentials(pfs.Credentials{Username: e.user, Password: e.password})
	f, err := sftp.Dial(t.Context(), e.url(""), pfs.WithCredentials(prov), sftp.WithKnownHosts(e.knownHosts), sftp.WithAgent(sftp.AgentOff))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	// A wrong password is an authentication error and nothing more.
	bad := pfs.StaticCredentials(pfs.Credentials{Username: e.user, Password: e.password + "x"})
	_, err = sftp.Dial(t.Context(), e.url(""), pfs.WithCredentials(bad), sftp.WithKnownHosts(e.knownHosts), sftp.WithAgent(sftp.AgentOff))
	if !errors.Is(err, sftp.ErrAuth) || strings.Contains(err.Error(), e.password) {
		t.Fatalf("wrong password: err = %v", err)
	}
}

func TestIntegrationOpenThroughRegistry(t *testing.T) {
	e := testEnv(t)
	if e.password == "" || e.knownHosts == "" {
		t.Skip("SFTP_TEST_PASSWORD and SFTP_TEST_KNOWN_HOSTS are not set")
	}
	u := e.url("dir") + "?agent=off&knownhosts=" + url.QueryEscape(e.knownHosts)
	fsys, err := pfs.Open(t.Context(), u, pfs.WithCredentials(pfs.StaticCredentials(pfs.Credentials{Password: e.password})))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.(*sftp.FS).Close() }()
	if fsys.Type() != "sftp" {
		t.Fatalf("Type = %q", fsys.Type())
	}
	if got, err := fsys.ReadFileContext(t.Context(), "sub/deep.txt"); err != nil || string(got) != "deep\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
}

func TestIntegrationReadFile(t *testing.T) {
	f := dialKey(t, "")
	tests := []struct{ name, want string }{
		{"hello.txt", "hello, world\n"},
		{"dir/a.txt", "a\n"},
		{"dir/b.txt", "b\n"},
		{"dir/sub/deep.txt", "deep\n"},
		{"ünïcödé.txt", "unicode\n"},
		{"link", "hello, world\n"},
	}
	for _, tt := range tests {
		got, err := f.ReadFile(tt.name)
		if err != nil || string(got) != tt.want {
			t.Errorf("ReadFile(%q) = %q, %v; want %q", tt.name, got, err, tt.want)
		}
	}
	if _, err := f.ReadFile("nope"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

func TestIntegrationStat(t *testing.T) {
	f := dialKey(t, "")
	fi, err := f.Stat("hello.txt")
	if err != nil || fi.Size() != 13 || fi.IsDir() || fi.ModTime().IsZero() {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	if a, ok := fi.Sys().(*sftp.Attr); !ok || a.Perm == 0 {
		t.Fatalf("Sys = %#v", fi.Sys())
	}
	if id, ok := pfs.FileID(fi); ok || id != "" {
		t.Fatalf("FileID = %q, %v", id, ok)
	}
	if v := pfs.Version(fi); v == "" {
		t.Fatal("empty Version")
	}
	if fi, err := f.Stat("dir/sub"); err != nil || !fi.IsDir() {
		t.Fatalf("Stat dir/sub = %v, %v", fi, err)
	}
	if fi, err := f.Stat("link"); err != nil || fi.Size() != 13 || fi.Mode()&fs.ModeSymlink != 0 {
		t.Fatalf("Stat link = %v, %v", fi, err)
	}
	typed, err := pfs.StatTyped(f, "hello.txt")
	if err != nil || typed.FSType() != "sftp" {
		t.Fatalf("StatTyped = %v, %v", typed, err)
	}
}

func TestIntegrationReadDirMany(t *testing.T) {
	f := dialKey(t, "")
	es, err := f.ReadDir("many")
	if err != nil || len(es) != 1500 {
		t.Fatalf("ReadDir(many) = %d entries, %v", len(es), err)
	}
	for i, e := range es {
		if want := fmt.Sprintf("f%04d", i); e.Name() != want {
			t.Fatalf("entry %d = %q, want %q (sorted listing)", i, e.Name(), want)
		}
	}
	fi, err := es[7].Info()
	if err != nil || fi.Size() != 5 {
		t.Fatalf("Info = %v, %v", fi, err)
	}
	// The same listing through a directory handle, in pages.
	d, err := f.Open("many")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	total := 0
	for {
		page, err := d.(fs.ReadDirFile).ReadDir(400)
		total += len(page)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if total != 1500 {
		t.Fatalf("paged listing = %d entries", total)
	}
}

func TestIntegrationSymlinks(t *testing.T) {
	f := dialKey(t, "")
	es, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var sawLink, sawEscape bool
	for _, e := range es {
		switch e.Name() {
		case "link":
			sawLink = e.Type()&fs.ModeSymlink != 0
		case "escape":
			sawEscape = e.Type()&fs.ModeSymlink != 0
		}
	}
	if !sawLink || !sawEscape {
		t.Fatalf("symlinks not listed as such: link=%v escape=%v", sawLink, sawEscape)
	}
	// The link inside the root works; the one that leaves it is refused.
	if got, err := f.ReadFile("link"); err != nil || string(got) != "hello, world\n" {
		t.Fatalf("link: %q, %v", got, err)
	}
	for name, op := range map[string]func() error{
		"ReadFile": func() error { _, err := f.ReadFile("escape"); return err },
		"Stat":     func() error { _, err := f.Stat("escape"); return err },
		"Open":     func() error { _, err := f.Open("escape"); return err },
	} {
		if err := op(); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("%s(escape) = %v, want an error matching ErrInvalid", name, err)
		}
	}
}

func bigHash(t *testing.T, f *sftp.FS) string {
	t.Helper()
	b, err := f.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestIntegrationBigFileCopy(t *testing.T) {
	f := dialKey(t, "")
	file, err := f.OpenContext(t.Context(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if fi, err := file.Stat(); err != nil || fi.Size() != bigSize {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	h := sha256.New()
	n, err := io.Copy(h, pfs.NewReader(t.Context(), file))
	if err != nil || n != bigSize {
		t.Fatalf("Copy = %d, %v", n, err)
	}
	if got, want := hex.EncodeToString(h.Sum(nil)), bigHash(t, f); got != want {
		t.Fatalf("sha256 = %s, want %s", got, want)
	}
	// ReadFile gives the same bytes.
	all, err := f.ReadFile("big.bin")
	if err != nil || len(all) != bigSize || sha256Hex(all) != bigHash(t, f) {
		t.Fatalf("ReadFile: %d bytes, %v", len(all), err)
	}
}

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestIntegrationBigFileRandomReadAt(t *testing.T) {
	f := dialKey(t, "")
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	r := rand.New(rand.NewPCG(7, 7)) //nolint:gosec // deterministic offsets
	for range 40 {
		off := r.IntN(bigSize)
		n := min(1+r.IntN(1<<20), bigSize-off)
		buf := make([]byte, n)
		if got, err := ra.ReadAt(buf, int64(off)); err != nil || got != n {
			t.Fatalf("ReadAt(%d, %d) = %d, %v", off, n, got, err)
		}
		if !bytes.Equal(buf, bytes.Repeat([]byte{'A'}, n)) {
			t.Fatalf("ReadAt(%d, %d) returned the wrong bytes", off, n)
		}
	}
	buf := make([]byte, 100)
	if n, err := ra.ReadAt(buf, bigSize-50); n != 50 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt across the end = %d, %v", n, err)
	}
	sk := file.(io.Seeker)
	if pos, err := sk.Seek(-10, io.SeekEnd); err != nil || pos != bigSize-10 {
		t.Fatalf("Seek = %d, %v", pos, err)
	}
	if b, err := io.ReadAll(file); err != nil || len(b) != 10 {
		t.Fatalf("tail = %d bytes, %v", len(b), err)
	}
}

func TestIntegrationConcurrentReaders(t *testing.T) {
	f := dialKey(t, "")
	want := bigHash(t, f)
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch i % 3 {
			case 0:
				b, err := f.ReadFile("big.bin")
				if err != nil || sha256Hex(b) != want {
					t.Errorf("reader %d: %d bytes, %v", i, len(b), err)
				}
			case 1:
				file, err := f.Open("big.bin")
				if err != nil {
					t.Errorf("reader %d: %v", i, err)
					return
				}
				defer func() { _ = file.Close() }()
				h := sha256.New()
				if _, err := io.Copy(h, file); err != nil || hex.EncodeToString(h.Sum(nil)) != want {
					t.Errorf("reader %d: copy: %v", i, err)
				}
			default:
				if es, err := f.ReadDir("many"); err != nil || len(es) != 1500 {
					t.Errorf("reader %d: %d entries, %v", i, len(es), err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestIntegrationFSTest(t *testing.T) {
	f := dialKey(t, "")
	sub, err := fs.Sub(f, "dir")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "a.txt", "b.txt", "sub/deep.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationSub(t *testing.T) {
	f := dialKey(t, "dir") // the URL path itself is the root
	if got, err := f.ReadFile("sub/deep.txt"); err != nil || string(got) != "deep\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	if _, err := f.Stat("hello.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file outside the root: %v", err)
	}
}

func TestIntegrationStrictHostKey(t *testing.T) {
	e := testEnv(t)
	if e.key == "" || e.knownHosts == "" {
		t.Skip("SFTP_TEST_KEY and SFTP_TEST_KNOWN_HOSTS are not set")
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	dial := func(kh string, opts ...pfs.OpenOption) (*sftp.FS, error) {
		all := append([]pfs.OpenOption{sftp.WithKeyFiles(e.key), sftp.WithKnownHosts(kh), sftp.WithAgent(sftp.AgentOff)}, opts...)
		return sftp.Dial(t.Context(), e.url(""), all...)
	}

	// A known_hosts entry for this host with another key: a changed key.
	other := newKnownHostsKey(t)
	wrong := write("wrong", knownhosts.Line([]string{e.addr}, other)+"\n")
	_, err := dial(wrong)
	var he *sftp.HostKeyError
	if !errors.As(err, &he) || !he.Changed || !errors.Is(err, sftp.ErrHostKey) {
		t.Fatalf("wrong key: err = %v", err)
	}
	if !strings.HasPrefix(he.Fingerprint, "SHA256:") || len(he.Known) != 1 {
		t.Fatalf("HostKeyError = %+v", he)
	}

	// An empty file: an unknown host.
	_, err = dial(write("empty", ""))
	if !errors.As(err, &he) || he.Changed {
		t.Fatalf("unknown host: err = %v", err)
	}

	// accept-new writes the key, after which strict works.
	fresh := filepath.Join(dir, "fresh")
	f, err := dial(fresh, sftp.WithHostKeyPolicy(sftp.HostKeyAcceptNew))
	if err != nil {
		t.Fatalf("accept-new: %v", err)
	}
	_ = f.Close()
	if b, err := os.ReadFile(fresh); err != nil || !strings.Contains(string(b), " AAAA") {
		t.Fatalf("known_hosts = %q, %v", b, err)
	}
	g, err := dial(fresh)
	if err != nil {
		t.Fatalf("strict with the recorded key: %v", err)
	}
	_ = g.Close()

	// accept-new does not overwrite a changed key.
	if _, err := dial(wrong, sftp.WithHostKeyPolicy(sftp.HostKeyAcceptNew)); !errors.Is(err, sftp.ErrHostKey) {
		t.Fatalf("accept-new over a wrong key: %v", err)
	}
	if b, _ := os.ReadFile(wrong); strings.Count(string(b), "\n") != 1 {
		t.Fatalf("accept-new modified a file that holds a changed key: %q", b)
	}
}

// newKnownHostsKey returns a public key that is not the server's.
func newKnownHostsKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	signer, err := ssh.ParsePrivateKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}

func TestIntegrationContextCancel(t *testing.T) {
	f := dialKey(t, "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.ReadFileContext(ctx, "big.bin"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatalf("after cancel: %v", err)
	}
}
