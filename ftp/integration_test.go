//go:build integration

package ftp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
)

// The tests run against the vsftpd and pure-ftpd containers of
// test/integration/vsftpd and test/integration/pureftpd (make ftp-up), and
// are skipped unless their environment variables are set:
//
//	FTP_TEST_VSFTPD           host:port of vsftpd (plain and AUTH TLS)
//	FTP_TEST_VSFTPD_IMPLICIT  host:port of vsftpd with implicit TLS
//	FTP_TEST_PUREFTPD         host:port of pure-ftpd (plain and AUTH TLS)
//	FTP_TEST_USER             login name on both servers
//	FTP_TEST_PASSWORD         its password
//	FTP_TEST_CA               the servers' certificates, a path list
//
// The servers hold the shared test tree of test/integration/testtree.sh at
// their root. Neither one is told its public address, so passive replies
// carry the container's address and exercise the NAT rewrite.
const bigSize = 5 << 20

type integrationEnv struct {
	user, password string
	roots          *x509.CertPool
}

func loadEnv(t *testing.T) integrationEnv {
	t.Helper()
	e := integrationEnv{user: os.Getenv("FTP_TEST_USER"), password: os.Getenv("FTP_TEST_PASSWORD")}
	ca := os.Getenv("FTP_TEST_CA")
	if ca == "" {
		t.Skip("FTP_TEST_CA is not set (see test/integration/vsftpd)")
	}
	e.roots = x509.NewCertPool()
	for _, p := range filepath.SplitList(ca) {
		pem, err := os.ReadFile(p) //nolint:gosec // a path the test runner gives
		if err != nil {
			t.Fatalf("FTP_TEST_CA: %v", err)
		}
		if !e.roots.AppendCertsFromPEM(pem) {
			t.Fatalf("FTP_TEST_CA: no certificate in %s", p)
		}
	}
	return e
}

type variant struct {
	name   string
	scheme string
	addr   string
	user   bool
	query  string
}

func variants(t *testing.T) []variant {
	t.Helper()
	var vs []variant
	for _, s := range []struct{ name, env string }{{"vsftpd", "FTP_TEST_VSFTPD"}, {"pureftpd", "FTP_TEST_PUREFTPD"}} {
		addr := os.Getenv(s.env)
		if addr == "" {
			continue
		}
		vs = append(vs,
			variant{name: s.name + "/anonymous", scheme: "ftp", addr: addr, query: "tls=none"},
			variant{name: s.name + "/user", scheme: "ftp", addr: addr, user: true, query: "tls=none"},
			variant{name: s.name + "/pasv", scheme: "ftp", addr: addr, query: "tls=none&noepsv"},
			variant{name: s.name + "/list", scheme: "ftp", addr: addr, query: "tls=none&nomlsd"},
			variant{name: s.name + "/explicit", scheme: "ftp", addr: addr, user: true, query: "tls=explicit"},
			variant{name: s.name + "/explicit-tls12", scheme: "ftp", addr: addr, user: true, query: "tls=explicit&tlsmax=1.2"},
			variant{name: s.name + "/prefer-anonymous", scheme: "ftp", addr: addr},
		)
	}
	if addr := os.Getenv("FTP_TEST_VSFTPD_IMPLICIT"); addr != "" {
		vs = append(vs,
			variant{name: "vsftpd/implicit", scheme: "ftps", addr: addr, user: true},
			variant{name: "vsftpd/implicit-tls12", scheme: "ftps", addr: addr, user: true, query: "tlsmax=1.2"},
		)
	}
	if len(vs) == 0 {
		t.Skip("FTP_TEST_VSFTPD and FTP_TEST_PUREFTPD are not set (see test/integration/vsftpd)")
	}
	return vs
}

func (v variant) url(e integrationEnv) string {
	u := url.URL{Scheme: v.scheme, Host: v.addr, Path: "/", RawQuery: v.query}
	if v.user {
		u.User = url.UserPassword(e.user, e.password)
	}
	return u.String()
}

func dialIntegration(t *testing.T, e integrationEnv, rawURL string, opts ...fs.OpenOption) *FS {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, err := Dial(ctx, rawURL, append([]fs.OpenOption{fs.WithRootCAs(e.roots)}, opts...)...)
	if err != nil {
		t.Fatalf("Dial(%s): %v", redact(rawURL), err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "?"
	}
	return u.Redacted()
}

func TestIntegrationTree(t *testing.T) {
	e := loadEnv(t)
	for _, v := range variants(t) {
		t.Run(v.name, func(t *testing.T) {
			f := dialIntegration(t, e, v.url(e))
			checkTree(t, f)
		})
	}
}

func checkTree(t *testing.T, f *FS) {
	t.Helper()
	ents, err := f.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}
	have := map[string]gofs.DirEntry{}
	for _, d := range ents {
		have[d.Name()] = d
	}
	for _, want := range []string{"hello.txt", "dir", "empty", "big.bin", "big.bin.sha256", "many", "ünïcödé.txt"} {
		if _, ok := have[want]; !ok {
			t.Errorf("ReadDir(.) lacks %q; got %q", want, names(ents))
		}
	}
	if d, ok := have["dir"]; ok && !d.IsDir() {
		t.Error("dir is not a directory")
	}
	for _, name := range []string{"link", "escape"} {
		if d, ok := have[name]; ok {
			t.Logf("%s listed as %v", name, d.Type())
		}
	}

	fi, err := f.Stat("hello.txt")
	if err != nil {
		t.Fatalf("Stat(hello.txt): %v", err)
	}
	if fi.Size() != 13 || fi.IsDir() {
		t.Errorf("Stat(hello.txt) size %d, dir %v", fi.Size(), fi.IsDir())
	}
	if d := time.Since(fi.ModTime()); d < -48*time.Hour || d > 48*time.Hour {
		t.Errorf("Stat(hello.txt) ModTime %v is far from now", fi.ModTime())
	}
	if a, ok := fi.Sys().(*Attr); ok {
		t.Logf("hello.txt: approx %v, id %q, version %q", a.Approx,
			fi.(interface{ FileID() string }).FileID(), fi.(interface{ Version() string }).Version())
	}
	if fi, err := f.Stat("dir/sub"); err != nil || !fi.IsDir() {
		t.Errorf("Stat(dir/sub) = %v, %v", fi, err)
	}
	if _, err := f.Stat("missing"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("Stat(missing) = %v, want ErrNotExist", err)
	}
	if _, err := f.ReadFile("missing"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("ReadFile(missing) = %v, want ErrNotExist", err)
	}

	for name, want := range map[string]string{"hello.txt": "hello, world\n", "ünïcödé.txt": "unicode\n", "dir/sub/deep.txt": "deep\n"} {
		if got, err := f.ReadFile(name); err != nil || string(got) != want {
			t.Errorf("ReadFile(%s) = %q, %v; want %q", name, got, err, want)
		}
	}
	if ents, err := f.ReadDir("empty"); err != nil || len(ents) != 0 {
		t.Errorf("ReadDir(empty) = %q, %v", names(ents), err)
	}
	if ents, err := f.ReadDir("many"); err != nil || len(ents) != 1500 {
		t.Errorf("ReadDir(many) = %d entries, %v; want 1500", len(ents), err)
	}

	big, err := f.ReadFile("big.bin")
	if err != nil {
		t.Fatalf("ReadFile(big.bin): %v", err)
	}
	sum, err := f.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatalf("ReadFile(big.bin.sha256): %v", err)
	}
	if got := sha256.Sum256(big); len(big) != bigSize || hex.EncodeToString(got[:]) != strings.TrimSpace(string(sum)) {
		t.Errorf("big.bin: %d bytes, sha256 %x, want %d bytes, %s", len(big), got, bigSize, sum)
	}
	checkRanges(t, f)

	sub, err := f.Sub("dir")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "a.txt", "b.txt", "sub/deep.txt"); err != nil {
		t.Errorf("fstest.TestFS(dir): %v", err)
	}
}

// checkRanges reads big.bin at scattered offsets, forward and back, and
// leaves a transfer half-read, which makes the client abort it.
func checkRanges(t *testing.T, f *FS) {
	t.Helper()
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	want := bytes.Repeat([]byte{'A'}, 4096)
	for _, off := range []int64{0, 4 << 20, 1 << 20, 1<<20 + 8192, 3 << 20} {
		p := make([]byte, 4096)
		if n, err := ra.ReadAt(p, off); err != nil || n != len(p) || !bytes.Equal(p, want) {
			t.Errorf("ReadAt(%d) = %d, %v", off, n, err)
		}
	}
	p := make([]byte, 100)
	n, err := ra.ReadAt(p, bigSize-10)
	if n != 10 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt(end-10) = %d, %v; want 10, EOF", n, err)
	}
	if _, err := ra.ReadAt(p, bigSize); !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt(size) = %v, want EOF", err)
	}
	// Half a sequential read, then other commands on the same file system.
	if _, err := io.ReadFull(file, make([]byte, 1<<20)); err != nil {
		t.Errorf("Read: %v", err)
	}
	if _, err := f.ReadDir("dir"); err != nil {
		t.Errorf("ReadDir during an open transfer: %v", err)
	}
}

// TestIntegrationAbort leaves transfers unfinished on a single connection,
// so each next command depends on the server settling after ABOR.
func TestIntegrationAbort(t *testing.T) {
	e := loadEnv(t)
	for _, v := range variants(t) {
		if strings.HasSuffix(v.name, "/list") || strings.HasSuffix(v.name, "/pasv") {
			continue
		}
		t.Run(v.name, func(t *testing.T) {
			f := dialIntegration(t, e, v.url(e), WithMaxConns(1), WithReads(0, -1), WithTimeouts(0, 0, 0, -1))
			for i := range 5 {
				file, err := f.Open("big.bin")
				if err != nil {
					t.Fatal(err)
				}
				p := make([]byte, 64<<10)
				if _, err := file.(io.ReaderAt).ReadAt(p, int64(i)<<20); err != nil {
					t.Fatalf("ReadAt round %d: %v", i, err)
				}
				_ = file.Close()
				if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
					t.Fatalf("ReadFile after abort round %d = %q, %v", i, got, err)
				}
			}
		})
	}
}

// TestIntegrationConnectionLimit asks for more connections than the servers
// allow from one address (10) and expects every read to succeed on the
// connections the server does accept.
func TestIntegrationConnectionLimit(t *testing.T) {
	e := loadEnv(t)
	for _, s := range []string{"FTP_TEST_VSFTPD", "FTP_TEST_PUREFTPD"} {
		addr := os.Getenv(s)
		if addr == "" {
			continue
		}
		t.Run(s, func(t *testing.T) {
			f := dialIntegration(t, e, "ftp://"+addr+"/?tls=none", WithMaxConns(20), WithReads(0, -1))
			var wg sync.WaitGroup
			for i := range 20 {
				wg.Go(func() {
					file, err := f.Open("big.bin")
					if err != nil {
						t.Errorf("Open: %v", err)
						return
					}
					defer func() { _ = file.Close() }()
					p := make([]byte, 1000)
					if _, err := file.(io.ReaderAt).ReadAt(p, int64(i)*200_000); err != nil {
						t.Errorf("ReadAt %d: %v", i, err)
					}
				})
			}
			wg.Wait()
			t.Logf("pool cap after the burst: %d", f.c.pool.Max())
			if got := f.c.pool.Max(); got > 10 {
				t.Errorf("pool cap = %d, want at most the server's 10", got)
			}
		})
	}
}

// TestIntegrationManyReaders runs 50 readers on one file system with the
// default of 4 connections, so most of them wait for a connection. Every
// reader checks the bytes it got against big.bin.
func TestIntegrationManyReaders(t *testing.T) {
	e := loadEnv(t)
	const readers = 50
	for _, s := range []string{"FTP_TEST_VSFTPD", "FTP_TEST_PUREFTPD"} {
		addr := os.Getenv(s)
		if addr == "" {
			continue
		}
		t.Run(s, func(t *testing.T) {
			f := dialIntegration(t, e, "ftp://"+addr+"/?tls=none", WithReads(0, -1))
			if got := f.c.opts.MaxConns; got != DefaultMaxConns {
				t.Fatalf("MaxConns = %d, want the default %d", got, DefaultMaxConns)
			}
			want := bytes.Repeat([]byte{'A'}, 4096)
			var wg sync.WaitGroup
			for i := range readers {
				wg.Go(func() {
					file, err := f.Open("big.bin")
					if err != nil {
						t.Errorf("reader %d: Open: %v", i, err)
						return
					}
					p := make([]byte, len(want))
					off := int64(i) * 100_000
					if n, err := file.(io.ReaderAt).ReadAt(p, off); err != nil || n != len(p) || !bytes.Equal(p, want) {
						t.Errorf("reader %d: ReadAt(%d) = %d, %v", i, off, n, err)
					}
					// Close before the next read: an open file holds one of the
					// 4 connections, so 4 readers holding big.bin while each
					// waited for a second one would deadlock.
					if err := file.Close(); err != nil {
						t.Errorf("reader %d: Close: %v", i, err)
					}
					if got, err := f.ReadFile("big.bin.sha256"); err != nil || len(strings.TrimSpace(string(got))) != 64 {
						t.Errorf("reader %d: ReadFile(big.bin.sha256) = %q, %v", i, got, err)
					}
				})
			}
			wg.Wait()
		})
	}
}

// TestIntegrationLargeListing lists large/ (10000 files, f000000 to f009999)
// by MLSD and by LIST and reads one of its files.
func TestIntegrationLargeListing(t *testing.T) {
	e := loadEnv(t)
	const count = 10000
	for _, v := range variants(t) {
		if !strings.HasSuffix(v.name, "/anonymous") && !strings.HasSuffix(v.name, "/list") {
			continue
		}
		t.Run(v.name, func(t *testing.T) {
			f := dialIntegration(t, e, v.url(e))
			ents, err := f.ReadDir("large")
			if err != nil {
				t.Fatalf("ReadDir(large): %v", err)
			}
			if len(ents) != count {
				t.Fatalf("ReadDir(large) = %d entries, want %d", len(ents), count)
			}
			got := names(ents)
			slices.Sort(got)
			if got[0] != "f000000" || got[count-1] != "f009999" {
				t.Errorf("first and last names = %q, %q; want f000000, f009999", got[0], got[count-1])
			}
			for i, n := range got {
				if want := fmt.Sprintf("f%06d", i); n != want {
					t.Fatalf("entry %d = %q, want %q", i, n, want)
				}
			}
			for _, name := range []string{"f000000", "f004321", "f009999"} {
				if b, err := f.ReadFile("large/" + name); err != nil || string(b) != name {
					t.Errorf("ReadFile(large/%s) = %q, %v", name, b, err)
				}
			}
		})
	}
}
