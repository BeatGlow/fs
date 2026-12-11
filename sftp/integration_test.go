//go:build integration

package sftp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"math/rand/v2"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp"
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
//
// make integration-sftp-compat runs the same tests against ProFTPD
// (test/integration/sftp-proftpd) and SFTPGo (test/integration/sftp-sftpgo).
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
func dialKey(t *testing.T, sub string, opts ...fs.OpenOption) *sftp.FS {
	t.Helper()
	e := testEnv(t)
	if e.key == "" || e.knownHosts == "" {
		t.Skip("SFTP_TEST_KEY and SFTP_TEST_KNOWN_HOSTS are not set")
	}
	all := append([]fs.OpenOption{sftp.WithIdentity(e.key), sftp.WithKnownHosts(e.knownHosts)}, opts...)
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
	prov := fs.StaticCredentials(fs.Credentials{Username: e.user, Password: e.password})
	f, err := sftp.Dial(t.Context(), e.url(""), fs.WithCredentials(prov), sftp.WithKnownHosts(e.knownHosts))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	// A wrong password is an authentication error and nothing more.
	bad := fs.StaticCredentials(fs.Credentials{Username: e.user, Password: e.password + "x"})
	_, err = sftp.Dial(t.Context(), e.url(""), fs.WithCredentials(bad), sftp.WithKnownHosts(e.knownHosts))
	if !errors.Is(err, sftp.ErrAuth) || strings.Contains(err.Error(), e.password) {
		t.Fatalf("wrong password: err = %v", err)
	}
}

func TestIntegrationOpenThroughRegistry(t *testing.T) {
	e := testEnv(t)
	if e.password == "" || e.knownHosts == "" {
		t.Skip("SFTP_TEST_PASSWORD and SFTP_TEST_KNOWN_HOSTS are not set")
	}
	u := e.url("dir") + ""
	fsys, err := fs.Open(t.Context(), u, sftp.WithKnownHosts(e.knownHosts), fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Password: e.password})))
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
	if _, err := f.ReadFile("nope"); !errors.Is(err, gofs.ErrNotExist) {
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
	if id, ok := fs.FileID(fi); ok || id != "" {
		t.Fatalf("FileID = %q, %v", id, ok)
	}
	if v := fs.Version(fi); v == "" {
		t.Fatal("empty Version")
	}
	if fi, err := f.Stat("dir/sub"); err != nil || !fi.IsDir() {
		t.Fatalf("Stat dir/sub = %v, %v", fi, err)
	}
	if fi, err := f.Stat("link"); err != nil || fi.Size() != 13 || fi.Mode()&gofs.ModeSymlink != 0 {
		t.Fatalf("Stat link = %v, %v", fi, err)
	}
	typed, err := fs.StatTyped(f, "hello.txt")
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
		page, err := d.(gofs.ReadDirFile).ReadDir(400)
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

func TestIntegrationReadDirLarge(t *testing.T) {
	const n = 10000
	f := dialKey(t, "")
	es, err := f.ReadDir("large")
	if err != nil || len(es) != n {
		t.Fatalf("ReadDir(large) = %d entries, %v", len(es), err)
	}
	for _, i := range []int{0, 1, n / 2, n - 1} {
		if want := fmt.Sprintf("f%06d", i); es[i].Name() != want {
			t.Fatalf("entry %d = %q, want %q (sorted listing)", i, es[i].Name(), want)
		}
	}
	for _, name := range []string{"f000000", "f005000", "f009999"} {
		if got, err := f.ReadFile("large/" + name); err != nil || string(got) != name {
			t.Fatalf("ReadFile(large/%s) = %q, %v", name, got, err)
		}
	}
	// The same listing through a directory handle, in pages.
	d, err := f.Open("large")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	seen := make(map[string]bool, n)
	for {
		page, err := d.(gofs.ReadDirFile).ReadDir(1000)
		for _, e := range page {
			seen[e.Name()] = true
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != n || !seen["f000000"] || !seen["f009999"] {
		t.Fatalf("paged listing has %d distinct names, want %d including first and last", len(seen), n)
	}
}

func TestIntegrationSymlinks(t *testing.T) {
	f := dialKey(t, "")
	es, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var sawLink bool
	for _, e := range es {
		if e.Name() == "link" {
			sawLink = e.Type()&gofs.ModeSymlink != 0
		}
	}
	if !sawLink {
		t.Fatal("link is not listed as a symlink")
	}
	if got, err := f.ReadFile("link"); err != nil || string(got) != "hello, world\n" {
		t.Fatalf("link: %q, %v", got, err)
	}
}

func TestIntegrationSymlinkEscape(t *testing.T) {
	f := dialKey(t, "")
	es, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var sawEscape bool
	for _, e := range es {
		if e.Name() == "escape" {
			sawEscape = e.Type()&gofs.ModeSymlink != 0
		}
	}
	if !sawEscape {
		t.Fatal("escape is not listed as a symlink")
	}
	if os.Getenv("SFTP_TEST_CONFINED_LINKS") == "1" {
		// SFTPGo resolves a link inside the user's virtual root, so the
		// target the client sees never leaves it.
		t.Skip("the server confines symlink targets to the user's root")
	}
	// A link that leaves the root is refused.
	for name, op := range map[string]func() error{
		"ReadFile": func() error { _, err := f.ReadFile("escape"); return err },
		"Stat":     func() error { _, err := f.Stat("escape"); return err },
		"Open":     func() error { _, err := f.Open("escape"); return err },
	} {
		if err := op(); !errors.Is(err, gofs.ErrInvalid) {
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
	n, err := io.Copy(h, fs.NewReader(t.Context(), file))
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
	// All 200 readers share one channel, and sftp-server answers in order,
	// so a READDIR can wait behind about 130 whole-file reads. Under the
	// load of the full Docker matrix that took longer than the default
	// 30s call timeout.
	f := dialKey(t, "", sftp.WithTimeouts(0, 3*time.Minute, 0, 0))
	want := bigHash(t, f)
	var wg sync.WaitGroup
	for i := range 200 {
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
	sub, err := gofs.Sub(f, "dir")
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
	if _, err := f.Stat("hello.txt"); !errors.Is(err, gofs.ErrNotExist) {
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
	dial := func(kh string, opts ...fs.OpenOption) (*sftp.FS, error) {
		all := append([]fs.OpenOption{sftp.WithIdentity(e.key), sftp.WithKnownHosts(kh), sftp.WithHostKeyPolicy(sftp.HostKeyStrict)}, opts...)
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

// keyCopy copies the test key to a private temp file, so tools that insist
// on 0600 work and the repository's file is never touched.
func keyCopy(t *testing.T, e env) string {
	t.Helper()
	if e.key == "" {
		t.Skip("SFTP_TEST_KEY is not set")
	}
	data, err := os.ReadFile(e.key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "id_test")
	if err := os.WriteFile(p, data, 0o600); err != nil { //nolint:gosec // a temp path
		t.Fatal(err)
	}
	return p
}

// trustServer returns the option that trusts the test server's recorded key.
func trustServer(t *testing.T, e env) fs.OpenOption {
	t.Helper()
	if e.knownHosts == "" {
		t.Skip("SFTP_TEST_KNOWN_HOSTS is not set")
	}
	return sftp.WithKnownHosts(e.knownHosts)
}

func TestIntegrationSSHAgent(t *testing.T) {
	e := testEnv(t)
	agentBin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skip("ssh-agent is not installed")
	}
	addBin, err := exec.LookPath("ssh-add")
	if err != nil {
		t.Skip("ssh-add is not installed")
	}
	key := keyCopy(t, e)
	// A short path: unix socket paths are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "sa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "a")
	cmd := exec.CommandContext(t.Context(), agentBin, "-D", "-a", sock) //nolint:gosec // test tools found on PATH
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for range 100 { // wait for the socket
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	add := exec.CommandContext(t.Context(), addBin, key) //nolint:gosec // test tools found on PATH
	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add: %v\n%s", err, out)
	}

	t.Setenv("SSH_AUTH_SOCK", sock)
	f, err := sftp.Dial(t.Context(), e.url(""), sftp.WithAgent(), trustServer(t, e))
	if err != nil {
		t.Fatalf("login through the agent: %v", err)
	}
	defer func() { _ = f.Close() }()
	if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	// Without WithAgent the same URL has nothing to log in with.
	if _, err := sftp.Dial(t.Context(), e.url(""), trustServer(t, e)); !errors.Is(err, sftp.ErrAuth) {
		t.Fatalf("without WithAgent: err = %v", err)
	}
}

func TestIntegrationEncryptedKey(t *testing.T) {
	e := testEnv(t)
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	key := keyCopy(t, e)
	if out, err := exec.CommandContext(t.Context(), keygen, "-p", "-f", key, "-P", "", "-N", "open sesame").CombinedOutput(); err != nil { //nolint:gosec // test tool found on PATH
		t.Fatalf("ssh-keygen -p: %v\n%s", err, out)
	}
	var realms []string
	helper := fs.NewHelper(fs.Helper{Credentials: func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		realms = append(realms, req.Realm)
		if !strings.HasPrefix(req.Realm, "key:SHA256:") {
			return fs.Credentials{}, fs.ErrNoCredentials
		}
		return fs.Credentials{Password: "open sesame"}, nil
	}})
	f, err := sftp.Dial(t.Context(), e.url(""), sftp.WithIdentity(key), trustServer(t, e), fs.WithCredentials(helper))
	if err != nil {
		t.Fatalf("login with the encrypted key: %v", err)
	}
	defer func() { _ = f.Close() }()
	if len(realms) != 1 {
		t.Fatalf("provider asked %q", realms)
	}
	if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	// The wrong passphrase fails with an authentication error, not a hang.
	wrong := fs.NewHelper(fs.Helper{Credentials: func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Password: "nope"}, nil
	}})
	_, err = sftp.Dial(t.Context(), e.url(""), sftp.WithIdentity(key), trustServer(t, e), fs.WithCredentials(wrong))
	if !errors.Is(err, sftp.ErrAuth) {
		t.Fatalf("wrong passphrase: err = %v", err)
	}
}

func TestIntegrationKeyProvider(t *testing.T) {
	e := testEnv(t)
	key := keyCopy(t, e)
	pem, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	var urls []*url.URL
	helper := fs.NewHelper(fs.Helper{Keys: func(_ context.Context, u *url.URL) ([]fs.Key, error) {
		urls = append(urls, u)
		return []fs.Key{{PEM: pem}}, nil
	}})
	f, err := sftp.Dial(t.Context(), e.url(""), trustServer(t, e), fs.WithCredentials(helper))
	if err != nil {
		t.Fatalf("login with a provided key: %v", err)
	}
	defer func() { _ = f.Close() }()
	if len(urls) == 0 || urls[0].Scheme != "sftp" || urls[0].User.Username() != e.user || urls[0].Host != e.addr {
		t.Fatalf("Keys URLs = %v", urls)
	}
	if got, err := f.ReadFile("dir/a.txt"); err != nil || string(got) != "a\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
}

func TestIntegrationUnknownKeyRejected(t *testing.T) {
	e := testEnv(t)
	_, priv, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	helper := fs.NewHelper(fs.Helper{Keys: func(context.Context, *url.URL) ([]fs.Key, error) {
		return []fs.Key{{Signer: priv}}, nil
	}})
	_, err = sftp.Dial(t.Context(), e.url(""), trustServer(t, e), fs.WithCredentials(helper))
	if !errors.Is(err, sftp.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}

func TestIntegrationAcceptNewDefault(t *testing.T) {
	e := testEnv(t)
	if e.key == "" {
		t.Skip("SFTP_TEST_KEY is not set")
	}
	kh := filepath.Join(t.TempDir(), "ssh", "known_hosts")
	dial := func(opts ...fs.OpenOption) (*sftp.FS, error) {
		return sftp.Dial(t.Context(), e.url(""),
			append([]fs.OpenOption{sftp.WithIdentity(e.key), sftp.WithKnownHosts(kh)}, opts...)...)
	}

	// First contact records the key.
	f, err := dial()
	if err != nil {
		t.Fatalf("first connect: %v", err)
	}
	_ = f.Close()
	data, err := os.ReadFile(kh)
	if err != nil || !strings.HasPrefix(string(data), "|1|") || strings.Contains(string(data), "127.0.0.1") {
		t.Fatalf("known_hosts = %q, %v", data, err)
	}
	g, err := dial()
	if err != nil {
		t.Fatalf("second connect: %v", err)
	}
	_ = g.Close()

	// The managed view of the same file.
	store := sftp.KnownHosts(kh, nil)
	es, err := store.TrustEntries(t.Context())
	if err != nil || len(es) != 1 || es[0].Type == "" || !strings.HasPrefix(es[0].Fingerprint, "SHA256:") {
		t.Fatalf("TrustEntries = %+v, %v", es, err)
	}

	// A tampered entry: the same host under another key.
	other := newKnownHostsKey(t)
	if err := os.WriteFile(kh, []byte(knownhosts.Line([]string{e.addr}, other)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = dial()
	var he *sftp.HostKeyError
	if !errors.As(err, &he) || !he.Changed || !errors.Is(err, sftp.ErrHostKey) || !strings.Contains(err.Error(), kh) {
		t.Fatalf("tampered entry: err = %v", err)
	}

	// Remove it through the store; the next connection asks again, and
	// with accept-new records the right key.
	es, err = store.TrustEntries(t.Context())
	if err != nil || len(es) != 1 {
		t.Fatalf("entries = %+v, %v", es, err)
	}
	if err := store.RemoveTrust(t.Context(), es[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveTrust(t.Context(), es[0].ID); !errors.Is(err, gofs.ErrNotExist) {
		t.Fatalf("second remove: %v", err)
	}
	if _, err := dial(sftp.WithHostKeyPolicy(sftp.HostKeyStrict)); !errors.Is(err, sftp.ErrHostKey) {
		t.Fatalf("strict with an empty file: %v", err)
	}
	h, err := dial()
	if err != nil {
		t.Fatalf("after removal: %v", err)
	}
	_ = h.Close()
	if es, _ = store.TrustEntries(t.Context()); len(es) != 1 {
		t.Fatalf("entries after re-record = %+v", es)
	}
}
