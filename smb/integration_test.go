//go:build integration

package smb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	gofs "io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"

	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// The tests run against the Samba container of test/integration/samba
// (make smb-up, or make integration-smb for every protocol variant) and are
// skipped unless SMB_TEST_ADDR is set:
//
//	SMB_TEST_ADDR          host:port of smbd
//	SMB_TEST_MAX_DIALECT   the container's server max protocol as a dialect
//	                       (2.0.2, 2.1, 3.0, 3.0.2 or 3.1.1); default 3.1.1

// allDialects adds vers=all to opts: the client offers only SMB 3.x by
// default, and the matrix of Samba servers includes SMB2_02 and SMB2_10.
func allDialects(opts ...fs.OpenOption) []fs.OpenOption {
	return append(slices.Clone(opts), WithDialects("all"))
}

func testAddr(t *testing.T) string {
	t.Helper()
	addr := os.Getenv("SMB_TEST_ADDR")
	if addr == "" {
		t.Skip("SMB_TEST_ADDR is not set")
	}
	return addr
}

func maxDialect(t *testing.T) wire.Dialect {
	t.Helper()
	s := os.Getenv("SMB_TEST_MAX_DIALECT")
	if s == "" {
		return wire.Dialect311
	}
	for _, d := range session.AllDialects {
		if d.String() == s {
			return d
		}
	}
	t.Fatalf("SMB_TEST_MAX_DIALECT %q is not a dialect", s)
	return 0
}

// TestIntegrationNegotiate offers all dialects, then each one on its own,
// and checks what Samba selects.
func TestIntegrationNegotiate(t *testing.T) {
	t.Parallel()
	addr, top := testAddr(t), maxDialect(t)
	offers := [][]wire.Dialect{nil}
	for _, d := range session.AllDialects {
		offers = append(offers, []wire.Dialect{d})
	}
	for _, offer := range offers {
		name, want := "all", top
		if offer != nil {
			name, want = offer[0].String(), offer[0]
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			n, err := probe(ctx, addr, "localhost", offer)
			if want > top || noCipherFor(want) {
				// Samba refuses 3.0 and 3.0.2, which only have
				// AES-128-CCM, when encryption is required with other
				// ciphers.
				if err == nil {
					t.Fatalf("server limited to %v accepted %v", top, n.Dialect)
				}
				return
			}
			if err != nil {
				t.Fatalf("probe: %v", err)
			}
			if n.Dialect != want {
				t.Errorf("dialect %v, want %v", n.Dialect, want)
			}
			if want == wire.Dialect311 && (n.Cipher == wire.CipherNone || n.Preauth == ([64]byte{})) {
				t.Errorf("3.1.1 without a cipher or pre-auth hash: cipher %d", n.Cipher)
			}
			if len(n.GSSToken) == 0 {
				t.Error("no SPNEGO token in the NEGOTIATE response")
			}
			t.Logf("%v cipher %s signing %s max read %d", n.Dialect, wire.CipherName(n.Cipher), wire.SigningName(n.SigningAlgorithm), n.MaxReadSize)
		})
	}
}

// dialPublic opens the guest share of the Samba container. It skips the
// test when the container requires encryption, which rules out guests.
func dialPublic(t *testing.T) *FS {
	t.Helper()
	skipGuestWhenEncrypted(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	f, err := Dial(ctx, "smb://"+testAddr(t)+"/public?unsigned=true", WithDialects("all"))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestIntegrationGuestTestFS(t *testing.T) {
	t.Parallel()
	f := dialPublic(t)
	sub, err := f.Sub("dir")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "a.txt", "b.txt", "sub/deep.txt"); err != nil {
		t.Error(err)
	}
}

func TestIntegrationGuestRead(t *testing.T) {
	t.Parallel()
	f := dialPublic(t)
	ents, err := f.ReadDirContext(t.Context(), ".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	t.Logf("root: %v", names)
	for _, want := range []string{"big.bin", "dir", "empty", "hello.txt", "link", "many", "ünïcödé.txt"} {
		if !slices.Contains(names, want) {
			t.Errorf("root listing lacks %q", want)
		}
	}
	if b, err := f.ReadFile("hello.txt"); err != nil || string(b) != "hello, world\n" {
		t.Errorf("hello.txt = %q, %v", b, err)
	}
	if b, err := f.ReadFile("link"); err != nil || string(b) != "hello, world\n" {
		t.Errorf("link = %q, %v", b, err)
	}
	if b, err := f.ReadFile("ünïcödé.txt"); err != nil || string(b) != "unicode\n" {
		t.Errorf("unicode = %q, %v", b, err)
	}
	want, err := f.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatal(err)
	}
	big, err := f.ReadFile("big.bin")
	sum := sha256.Sum256(big)
	if err != nil || len(big) != 5<<20 || hex.EncodeToString(sum[:]) != strings.TrimSpace(string(want)) {
		t.Errorf("big.bin: %d bytes, %v", len(big), err)
	}
	many, err := f.ReadDir("many")
	if err != nil || len(many) != 1500 {
		t.Errorf("many: %d entries, %v", len(many), err)
	}
	fi, err := f.Stat("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	id, ok := fs.FileID(fi)
	t.Logf("hello.txt: %v id %q (%v) version %q", fi, id, ok, fs.Version(fi))
	if _, err := f.Stat("missing"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("Stat(missing) = %v", err)
	}
	if _, err := f.ReadFile("escape"); err == nil {
		t.Error("escape symlink was readable")
	} else {
		t.Logf("escape: %v", err)
	}
}

func TestIntegrationPrivateRefusesAnonymous(t *testing.T) {
	t.Parallel()
	_, err := Dial(t.Context(), "smb://"+testAddr(t)+"/private?unsigned=true", WithDialects("all"))
	if !errors.Is(err, ErrAuth) {
		t.Errorf("Dial(private) = %v, want ErrAuth", err)
	}
	// By default the anonymous session itself is refused as unsigned.
	_, err = Dial(t.Context(), "smb://"+testAddr(t)+"/public", WithDialects("all"))
	if want := unsignedRefusal(); !errors.Is(err, want) {
		t.Errorf("Dial(public) = %v, want %v", err, want)
	}
}

// countingCreds answers with c and records the requests.
type countingCreds struct {
	c        fs.Credentials
	mu       sync.Mutex
	attempts []int
	urls     []string
}

func (p *countingCreds) Credentials(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attempts = append(p.attempts, req.Attempt)
	p.urls = append(p.urls, req.URL.String())
	return p.c, nil
}

// signingMandatory reports whether the container runs with server signing =
// mandatory (SMB_TEST_SIGNING=mandatory).
func signingMandatory() bool { return os.Getenv("SMB_TEST_SIGNING") == "mandatory" }

func TestIntegrationLogin(t *testing.T) {
	t.Parallel()
	addr := testAddr(t)
	alice := fs.Credentials{Username: "alice", Password: "alice"}
	tests := []struct {
		name     string
		url      string
		creds    *countingCreds
		opts     []fs.OpenOption
		want     error // nil: success
		attempts []int
		guest    bool
	}{
		{name: "provider", url: "/private", creds: &countingCreds{c: alice}, attempts: []int{1}},
		{name: "provider with domain", url: "/private", creds: &countingCreds{c: fs.Credentials{Username: "alice", Password: "alice", Domain: "WORKGROUP"}}, attempts: []int{1}},
		{name: "url password", url: "//alice:alice@" + addr + "/private"},
		{name: "url domain", url: "//WORKGROUP;alice:alice@" + addr + "/private"},
		{name: "wrong password", url: "/private", creds: &countingCreds{c: fs.Credentials{Username: "alice", Password: "nope"}}, want: ErrAuth, attempts: []int{1, 2, 3}},
		{name: "wrong url password", url: "//alice:nope@" + addr + "/private", want: ErrAuth},
		{name: "user without password", url: "//alice@" + addr + "/private", want: ErrAuth},
		{name: "user not allowed on share", url: "/private", creds: &countingCreds{c: fs.Credentials{Username: "bob", Password: "bob"}}, want: ErrAuth, attempts: []int{1, 2, 3}},
		{name: "anonymous refused, then provider", url: "/private", creds: &countingCreds{c: alice}, attempts: []int{1}},
		// Samba answers ACCESS_DENIED here; the NAS-style BAD_NETWORK_NAME
		// is covered against the fake server.
		{name: "nas-like share anonymous", url: "/music?unsigned=true", want: ErrAuth},
		{name: "nas-like share with provider", url: "/music", creds: &countingCreds{c: alice}, attempts: []int{1}},
		{name: "missing share with user", url: "//alice:alice@" + addr + "/nope", want: gofs.ErrNotExist},
		{name: "guest", url: "//guest@" + addr + "/public?unsigned=true", guest: true},
		{name: "guest needs unsigned", url: "//guest@" + addr + "/public", want: unsignedRefusal()},
		{name: "require signing anonymous", url: "/public?sign=true", want: ErrAuth},
		{name: "require signing user", url: "/private?sign=true", creds: &countingCreds{c: alice}, attempts: []int{1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.guest {
				skipGuestWhenEncrypted(t)
			}
			raw := "smb:" + tt.url
			if !strings.HasPrefix(tt.url, "//") {
				raw = "smb://" + addr + tt.url
			}
			opts := tt.opts
			if tt.creds != nil {
				opts = append(opts, fs.WithCredentials(tt.creds))
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			f, err := Dial(ctx, raw, allDialects(opts...)...)
			if tt.creds != nil && !slices.Equal(tt.creds.attempts, tt.attempts) {
				t.Errorf("attempts = %v, want %v", tt.creds.attempts, tt.attempts)
			}
			if tt.creds != nil {
				for _, u := range tt.creds.urls {
					if strings.Contains(u, "alice:") || strings.Contains(u, "nope") {
						t.Errorf("credential request URL %q carries a password", u)
					}
				}
			}
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("Dial = %v, want %v", err, tt.want)
				}
				if strings.Contains(err.Error(), "alice:alice") || strings.Contains(err.Error(), ":nope") {
					t.Errorf("error %q carries a password", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer func() { _ = f.Close() }()
			s := f.c.cur.sess
			if s.IsGuest() != tt.guest {
				t.Errorf("guest = %v, want %v", s.IsGuest(), tt.guest)
			}
			if !tt.guest && !s.Signed() {
				t.Error("user session is not signed")
			}
			t.Logf("dialect %v, signing algorithm %d, guest %v", f.c.cur.conn.Negotiated().Dialect, s.SigningAlgorithm, s.IsGuest())
			if b, err := f.ReadFile("hello.txt"); err != nil || string(b) != "hello, world\n" {
				t.Errorf("hello.txt = %q, %v", b, err)
			}
			if _, err := f.ReadDir("."); err != nil {
				t.Errorf("ReadDir: %v", err)
			}
		})
	}
}

func TestIntegrationSignedTestFS(t *testing.T) {
	t.Parallel()
	f, err := Dial(t.Context(), "smb://"+testAddr(t)+"/private", fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "alice", Password: "alice"})), WithDialects("all"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if !f.c.cur.sess.Signed() {
		t.Error("alice's session is not signed")
	}
	if signingMandatory() && !f.c.cur.conn.Negotiated().SigningRequired() {
		t.Error("server signing = mandatory, but NEGOTIATE does not require signing")
	}
	// fstest reads every file in tiny pieces, so skip the 5 MiB big.bin.
	sub, err := f.Sub("dir")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "sub/deep.txt"); err != nil {
		t.Error(err)
	}
	b, err := f.ReadFile("big.bin")
	sum := sha256.Sum256(b)
	want, _ := f.ReadFile("big.bin.sha256")
	if err != nil || hex.EncodeToString(sum[:]) != strings.TrimSpace(string(want)) {
		t.Errorf("big.bin over a signed session: %d bytes, %v", len(b), err)
	}
}

// encryptionRequired reports whether the container requires encryption
// (SMB_TEST_ENCRYPT=required), so guest and anonymous access fails.
func encryptionRequired() bool { return os.Getenv("SMB_TEST_ENCRYPT") == "required" }

// noCipherFor reports whether the container requires encryption with a
// cipher that dialect d cannot use: 3.0 and 3.0.2 know only AES-128-CCM.
func noCipherFor(d wire.Dialect) bool {
	c := os.Getenv("SMB_TEST_CIPHER")
	return encryptionRequired() && d.Is3() && d != wire.Dialect311 && c != "" && c != "AES-128-CCM"
}

// unsignedRefusal is the error for an anonymous or guest login without
// unsigned=true: ErrUnsigned, or ErrAuth when the server requires
// encryption and refuses such a login itself (ErrUnsigned wraps ErrAuth).
func unsignedRefusal() error {
	if encryptionRequired() {
		return ErrAuth
	}
	return ErrUnsigned
}

func skipGuestWhenEncrypted(t *testing.T) {
	t.Helper()
	if encryptionRequired() {
		t.Skip("guest access is refused when the server requires encryption")
	}
}

func TestIntegrationEncryption(t *testing.T) {
	t.Parallel()
	addr, top := testAddr(t), maxDialect(t)
	alice := fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "alice", Password: "alice"}))
	tests := []struct {
		name string
		url  string

		// tree: the share asks for encryption; session: every request is
		// encrypted on 3.x; needs3: the dial fails on 2.x.
		tree, session, needs3 bool
	}{
		{name: "share requires encryption", url: "/secure?encrypt=off", tree: true, session: encryptionRequired(), needs3: true},
		{name: "client requires encryption", url: "/private?encrypt=on", session: true, needs3: true},
		{name: "encrypted by default", url: "/private", session: true},
		{name: "off, server decides", url: "/private?encrypt=off", session: encryptionRequired()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			f, err := Dial(ctx, "smb://"+addr+tt.url, alice, WithDialects("all"))
			if !top.Is3() && tt.needs3 {
				if err == nil {
					_ = f.Close()
					t.Fatalf("encryption on %v succeeded", top)
				}
				return
			}
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer func() { _ = f.Close() }()
			s, tr := f.c.cur.sess, f.c.cur.tree
			t.Logf("dialect %v, cipher %#x, session encrypted %v, tree encrypted %v", f.c.cur.conn.Negotiated().Dialect, s.Cipher, s.Encrypted, tr.Encrypted)
			// A server that requires encryption marks every share too; 2.x
			// encrypts nothing.
			if s.Encrypted != (tt.session && top.Is3()) || tr.Encrypted != (tt.tree || encryptionRequired()) {
				t.Errorf("session encrypted %v, tree encrypted %v; want %v, %v", s.Encrypted, tr.Encrypted, tt.session, tt.tree)
			}
			if want := os.Getenv("SMB_TEST_CIPHER"); want != "" && top.Is3() && wire.CipherName(s.Cipher) != want {
				t.Errorf("cipher %s, want %s", wire.CipherName(s.Cipher), want)
			}
			b, err := f.ReadFile("big.bin")
			sum := sha256.Sum256(b)
			want, _ := f.ReadFile("big.bin.sha256")
			if err != nil || hex.EncodeToString(sum[:]) != strings.TrimSpace(string(want)) {
				t.Errorf("big.bin: %d bytes, %v", len(b), err)
			}
			sub, err := f.Sub("dir")
			if err != nil {
				t.Fatal(err)
			}
			if err := fstest.TestFS(sub, "sub/deep.txt"); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestIntegrationConcurrentReaders reads big.bin from 200 goroutines at
// once over one connection, each with a pipelined ReadAt of the whole file
// or sequential Reads through the read-ahead buffer, and checks every
// checksum. More readers than MaxOpenFiles makes Open wait for slots.
func TestIntegrationConcurrentReaders(t *testing.T) {
	t.Parallel()
	addr := testAddr(t)
	alice := fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "alice", Password: "alice"}))
	tests := []struct {
		name string
		url  string
		opts []fs.OpenOption
	}{
		{name: "guest", url: "/public?rsize=262144&unsigned=true"},
		{name: "user", url: "/private", opts: []fs.OpenOption{alice}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.opts == nil {
				skipGuestWhenEncrypted(t)
			}
			f, err := Dial(t.Context(), "smb://"+addr+tt.url, allDialects(tt.opts...)...)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer func() { _ = f.Close() }()
			sum, err := f.ReadFile("big.bin.sha256")
			if err != nil {
				t.Fatal(err)
			}
			want := strings.TrimSpace(string(sum))
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			start := time.Now()
			var wg sync.WaitGroup
			for i := range 200 {
				wg.Go(func() {
					file, err := f.OpenContext(ctx, "big.bin")
					if err != nil {
						t.Errorf("reader %d: Open: %v", i, err)
						return
					}
					defer func() { _ = file.Close() }()
					r := file.(*File)
					h := sha256.New()
					if i%2 == 0 {
						fi, _ := r.Stat()
						p := make([]byte, fi.Size())
						if n, err := r.ReadAtContext(ctx, p, 0); n != len(p) || err != nil {
							t.Errorf("reader %d: ReadAt = %d, %v", i, n, err)
							return
						}
						h.Write(p)
					} else {
						buf := make([]byte, 8192)
						for {
							n, err := r.ReadContext(ctx, buf)
							h.Write(buf[:n])
							if errors.Is(err, io.EOF) {
								break
							}
							if err != nil {
								t.Errorf("reader %d: Read: %v", i, err)
								return
							}
						}
					}
					if got := hex.EncodeToString(h.Sum(nil)); got != want {
						t.Errorf("reader %d: sha256 %s, want %s", i, got, want)
					}
				})
			}
			wg.Wait()
			t.Logf("200 readers × 5 MiB in %v", time.Since(start))
		})
	}
}

// TestIntegrationShares opens the server without a share: the root lists
// the disk shares, secret$ only with hidden=true, and a share that refuses
// the anonymous session asks the provider once and then opens.
func TestIntegrationShares(t *testing.T) {
	t.Parallel()
	addr := testAddr(t)
	alice := fs.Credentials{Username: "alice", Password: "alice"}
	names := func(f *FS) []string {
		t.Helper()
		ents, err := f.ReadDir(".")
		if err != nil {
			t.Fatalf("ReadDir(.): %v", err)
		}
		var out []string
		for _, e := range ents {
			s, ok := mustInfo(t, e).Sys().(*Share)
			if !ok || s.Name != e.Name() || !e.IsDir() {
				t.Errorf("entry %v: Sys() = %v", e, mustInfo(t, e).Sys())
			}
			out = append(out, e.Name())
		}
		return out
	}
	tests := []struct {
		name  string
		query string
		creds *countingCreds
		want  []string
	}{
		{name: "anonymous", want: []string{"fruit", "music", "private", "public", "secure"}},
		{name: "hidden", query: "?hidden=true", want: []string{"fruit", "music", "private", "public", "secret$", "secure"}},
		{name: "user", creds: &countingCreds{c: alice}, want: []string{"fruit", "music", "private", "public", "secure"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.creds == nil {
				skipGuestWhenEncrypted(t)
			}
			var opts []fs.OpenOption
			if tt.creds != nil {
				opts = append(opts, fs.WithCredentials(tt.creds))
			} else {
				opts = append(opts, WithAllowUnsigned())
			}
			f, err := Dial(t.Context(), "smb://"+addr+"/"+tt.query, allDialects(opts...)...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if got := names(f); !slices.Equal(got, tt.want) {
				t.Errorf("shares = %q, want %q", got, tt.want)
			}
			if tt.creds == nil {
				data, err := f.ReadFile("public/hello.txt")
				if err != nil || string(data) != "hello, world\n" {
					t.Errorf("ReadFile(public/hello.txt) = %q, %v", data, err)
				}
				// No provider: the private share stays closed.
				if _, err := f.Stat("private"); !errors.Is(err, ErrAuth) {
					t.Errorf("Stat(private) = %v, want ErrAuth", err)
				}
				return
			}
			data, err := f.ReadFile("private/hello.txt")
			if err != nil || string(data) != "hello, world\n" {
				t.Errorf("ReadFile(private/hello.txt) = %q, %v", data, err)
			}
			sub, err := fs.Sub(f, "private/dir")
			if err != nil {
				t.Fatal(err)
			}
			if data, err := gofs.ReadFile(sub, "sub/deep.txt"); err != nil || string(data) != "deep\n" {
				t.Errorf("ReadFile(private/dir/sub/deep.txt) = %q, %v", data, err)
			}
		})
	}
	t.Run("upgrade", func(t *testing.T) {
		t.Parallel()
		skipGuestWhenEncrypted(t)
		creds := &countingCreds{c: alice}
		f, err := Dial(t.Context(), "smb://"+addr+"/", fs.WithCredentials(creds), WithAllowUnsigned(), WithDialects("all"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		for _, p := range []string{"public/hello.txt", "private/hello.txt", "music/hello.txt"} {
			if _, err := f.ReadFile(p); err != nil {
				t.Errorf("ReadFile(%s) = %v", p, err)
			}
		}
		if !slices.Equal(creds.attempts, []int{1}) {
			t.Errorf("provider attempts = %v, want [1]", creds.attempts)
		}
	})
}

// TestIntegrationRestartMidRead restarts the Samba container halfway
// through reading big.bin: the read must carry on after the client dials
// again and give the right checksum. It runs only when SMB_TEST_CONTAINER
// names the container (make integration-smb sets it), and it is not
// parallel, so it runs before the parallel tests are resumed.
func TestIntegrationRestartMidRead(t *testing.T) {
	addr := testAddr(t)
	name := os.Getenv("SMB_TEST_CONTAINER")
	if name == "" {
		t.Skip("SMB_TEST_CONTAINER is not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	creds := fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "alice", Password: "alice"}))
	f, err := Dial(ctx, "smb://alice@"+addr+"/private?readahead=-1", creds, WithDialects("all"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	want, err := f.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatal(err)
	}
	file, err := f.OpenContext(ctx, "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	h := sha256.New()
	if _, err := io.CopyN(h, file, 1<<20); err != nil {
		t.Fatal(err)
	}
	first := f.c.cur
	if out, err := exec.CommandContext(ctx, "docker", "restart", "-t", "1", name).CombinedOutput(); err != nil { //nolint:gosec // the container name comes from the test runner
		t.Fatalf("docker restart: %v: %s", err, out)
	}
	n, err := io.Copy(h, file)
	if err != nil {
		t.Fatalf("read after the restart: %v", err)
	}
	if n != 5<<20-1<<20 {
		t.Errorf("read %d bytes after the restart, want %d", n, 4<<20)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != strings.TrimSpace(string(want)) {
		t.Errorf("sha256 %s, want %s", got, want)
	}
	if f.c.cur == first {
		t.Error("the read did not reconnect")
	}
}

// TestIntegrationFruit reads the fruit share, which runs vfs_fruit, catia
// and streams_xattr like a NAS that serves Macs. A file whose name on disk
// has a colon, which SMB names cannot hold, is listed under the name Samba
// makes up for it (an 8.3 name such as C69YSY~1.TXT); that name must open.
// A 255-byte name lists and opens too.
func TestIntegrationFruit(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	creds := fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "alice", Password: "alice"}))
	f, err := Dial(ctx, "smb://alice@"+testAddr(t)+"/fruit", creds, WithDialects("all"))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := fstest.TestFS(f, "hello.txt", "a.txt", "sub/deep.txt"); err != nil {
		t.Error(err)
	}
	ents, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("L", 251) + ".txt"
	known := map[string]bool{"a.txt": true, "b.txt": true, "hello.txt": true, "sub": true}
	var got []string
	for _, e := range ents {
		if known[e.Name()] {
			continue
		}
		b, err := f.ReadFile(e.Name())
		if err != nil {
			t.Errorf("ReadFile(%q): %v", e.Name(), err)
			continue
		}
		got = append(got, string(b))
		if e.Name() == long && string(b) != "long\n" {
			t.Errorf("%q holds %q", long, b)
		}
	}
	slices.Sort(got)
	if want := []string{"colon\n", "long\n"}; !slices.Equal(got, want) {
		t.Errorf("the other entries hold %q, want %q", got, want)
	}
}
