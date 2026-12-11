package sftp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
)

func newKey(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, priv
}

func writeKey(t *testing.T, priv ed25519.PrivateKey, passphrase string) string {
	t.Helper()
	var blk *pem.Block
	var err error
	if passphrase == "" {
		blk, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(p, pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// noPasswordURL is the URL of srv with a user name and no password.
func noPasswordURL(srv *sftptest.Server, user, p string) string {
	u := url.URL{Scheme: "sftp", Host: srv.Addr(), Path: p}
	if user != "" {
		u.User = url.User(user)
	}
	return u.String()
}

func TestKeyFileLogin(t *testing.T) {
	t.Parallel()
	signer, priv := newKey(t)
	plain, enc := writeKey(t, priv, ""), writeKey(t, priv, "open sesame")
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	base := []fs.OpenOption{WithInsecureHostKey()}

	tests := []struct {
		name string
		url  string
		opts []fs.OpenOption
		ok   bool
	}{
		{"key option", noPasswordURL(srv, "alice", "/"), []fs.OpenOption{WithIdentity(plain)}, true},
		// Decrypting the key runs bcrypt, which takes tens of seconds under
		// -race on a loaded machine, so this case does not use the default
		// DialTimeout.
		{"encrypted key with passphrase", noPasswordURL(srv, "alice", "/"), []fs.OpenOption{WithIdentity(enc),
			WithTimeouts(5*time.Minute, 0, 0, 0),
			fs.WithCredentials(fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
				if req.Realm != "key:"+ssh.FingerprintSHA256(signer.PublicKey()) || req.URL == nil || req.URL.Scheme != "sftp" || req.URL.User.Username() != "alice" {
					t.Errorf("request = %+v", req)
				}
				return fs.Credentials{Password: "open sesame"}, nil
			}))}, true},
		{"encrypted key, no provider", noPasswordURL(srv, "alice", "/"), []fs.OpenOption{WithIdentity(enc)}, false},
		{"no key", noPasswordURL(srv, "alice", "/"), nil, false},
		{"password refused by a key-only server", urlFor(srv, "/"), nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := Dial(context.Background(), tt.url, append(append([]fs.OpenOption{}, base...), tt.opts...)...)
			if !tt.ok {
				if !errors.Is(err, ErrAuth) {
					t.Fatalf("err = %v, want ErrAuth", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := f.Stat("hello.txt"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUnreadableKeyFileIsNamedInError(t *testing.T) {
	t.Parallel()
	signer, _ := newKey(t)
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	missing := filepath.Join(t.TempDir(), "id_missing")
	_, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(), WithIdentity(missing))
	if !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), "id_missing") {
		t.Fatalf("err = %v", err)
	}
}

func TestCredentialsProviderLogin(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	var mu sync.Mutex
	var reqs []fs.CredentialRequest
	prov := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		mu.Lock()
		defer mu.Unlock()
		reqs = append(reqs, req)
		return fs.Credentials{Username: sftptest.DefaultUser, Password: sftptest.DefaultPassword}, nil
	})
	// No user, no password in the URL: the provider supplies both.
	f, err := Dial(context.Background(), noPasswordURL(srv, "", "/"), WithInsecureHostKey(), fs.WithCredentials(prov))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if len(reqs) != 2 || reqs[0].URL.User.Username() != "" || reqs[1].URL.User.Username() != sftptest.DefaultUser {
		t.Fatalf("requests = %+v", reqs)
	}
	// The provider wins over a password in the URL.
	wrong := url.URL{Scheme: "sftp", User: url.UserPassword(sftptest.DefaultUser, "wrong"), Host: srv.Addr(), Path: "/"}
	g, err := Dial(context.Background(), wrong.String(), WithInsecureHostKey(), fs.WithCredentials(prov))
	if err != nil {
		t.Fatalf("provider did not override the URL password: %v", err)
	}
	_ = g.Close()
	// A provider that has nothing fails with ErrAuth.
	none := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{}, fs.ErrNoCredentials
	})
	if _, err := Dial(context.Background(), noPasswordURL(srv, "", "/"), WithInsecureHostKey(), fs.WithCredentials(none)); !errors.Is(err, ErrAuth) {
		t.Fatalf("no user: err = %v", err)
	}
	if _, err := Dial(context.Background(), noPasswordURL(srv, sftptest.DefaultUser, "/"), WithInsecureHostKey(), fs.WithCredentials(none)); !errors.Is(err, ErrAuth) {
		t.Fatalf("no password: err = %v", err)
	}
	// WithUser names the user when the URL does not.
	h, err := Dial(context.Background(), noPasswordURL(srv, "", "/"), WithInsecureHostKey(), WithUser(sftptest.DefaultUser),
		fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Password: sftptest.DefaultPassword})))
	if err != nil {
		t.Fatal(err)
	}
	_ = h.Close()
}

func TestWrongPassword(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	u := url.URL{Scheme: "sftp", User: url.UserPassword(sftptest.DefaultUser, "hunter2-wrong"), Host: srv.Addr(), Path: "/"}
	_, err := Dial(context.Background(), u.String(), WithInsecureHostKey())
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaks the password: %v", err)
	}
}

func serveAgent(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()
	sock, _ := serveAgentCounting(t, key)
	return sock
}

// serveAgentCounting serves an agent holding key on a unix socket and counts
// the connections it accepts.
func serveAgentCounting(t *testing.T, key ed25519.PrivateKey) (string, *atomic.Int32) {
	t.Helper()
	var conns atomic.Int32
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { _ = c.Close() }(); _ = agent.ServeAgent(kr, c) }()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	return sock, &conns
}

func TestAgentSocketOption(t *testing.T) {
	t.Parallel()
	signer, priv := newKey(t)
	sock := serveAgent(t, priv)
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	gone := filepath.Join(t.TempDir(), "gone")
	tests := []struct {
		name  string
		query string
		opts  []fs.OpenOption
		ok    bool
		err   string
	}{
		{name: "WithAgentSocket logs in", opts: []fs.OpenOption{WithAgentSocket(sock)}, ok: true},
		{name: "no agent option", err: "no authentication method"},
		{name: "unreachable agent is named", opts: []fs.OpenOption{WithAgentSocket(gone)}, err: "ssh-agent"},
		{name: "agent in the URL is refused", query: "?agent=on", opts: []fs.OpenOption{WithAgentSocket(sock)}, err: "agent"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/")+tt.query, append([]fs.OpenOption{WithInsecureHostKey()}, tt.opts...)...)
			if tt.ok {
				if err != nil {
					t.Fatal(err)
				}
				_ = f.Close()
				return
			}
			if err == nil {
				_ = f.Close()
				t.Fatal("Dial succeeded")
			}
			if !strings.Contains(err.Error(), tt.err) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.err)
			}
		})
	}
}

// TestNoOptionsNeverContactsAgent checks that, with a reachable agent in
// SSH_AUTH_SOCK, a dial without WithAgent never connects to it. It sets the
// environment, so it cannot run in parallel.
func TestNoOptionsNeverContactsAgent(t *testing.T) {
	signer, priv := newKey(t)
	sock, conns := serveAgentCounting(t, priv)
	t.Setenv("SSH_AUTH_SOCK", sock)
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	tests := []struct {
		name  string
		query string
		opts  []fs.OpenOption
	}{
		{name: "no options"},
		{name: "identity file that is missing", opts: []fs.OpenOption{WithIdentity(filepath.Join(t.TempDir(), "absent"))}},
		{name: "agent in the URL", query: "?agent=on"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/")+tt.query, append([]fs.OpenOption{WithInsecureHostKey()}, tt.opts...)...)
			if err == nil {
				_ = f.Close()
				t.Fatal("Dial succeeded without the agent")
			}
			if n := conns.Load(); n != 0 {
				t.Fatalf("agent saw %d connections, want 0", n)
			}
		})
	}
}

// TestAgentFromEnvironment checks where WithAgent finds the socket. It sets
// the environment, so it cannot run in parallel.
func TestAgentFromEnvironment(t *testing.T) {
	signer, priv := newKey(t)
	envSock, envConns := serveAgentCounting(t, priv)
	optSock, optConns := serveAgentCounting(t, priv)
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	gone := filepath.Join(t.TempDir(), "gone")
	tests := []struct {
		name     string
		env      string
		opt      Option
		wantErr  string
		wantEnv  bool
		wantOpts bool
	}{
		{name: "WithAgent uses SSH_AUTH_SOCK", env: envSock, opt: WithAgent(), wantEnv: true},
		{name: "WithAgentSocket uses its path", env: gone, opt: WithAgentSocket(optSock), wantOpts: true},
		{name: "WithAgentSocket beats SSH_AUTH_SOCK", env: envSock, opt: WithAgentSocket(optSock), wantOpts: true},
		{name: "WithAgent, SSH_AUTH_SOCK unset", env: "", opt: WithAgent(), wantErr: "SSH_AUTH_SOCK is not set"},
		{name: "WithAgent, SSH_AUTH_SOCK unreachable", env: gone, opt: WithAgent(), wantErr: "ssh-agent"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SSH_AUTH_SOCK", tt.env)
			envConns.Store(0)
			optConns.Store(0)
			f, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(), tt.opt)
			if tt.wantErr != "" {
				if err == nil {
					_ = f.Close()
					t.Fatal("Dial succeeded")
				}
				if !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want ErrAuth naming %q", err, tt.wantErr)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				_ = f.Close()
			}
			if got := envConns.Load() > 0; got != tt.wantEnv {
				t.Errorf("environment agent contacted = %v, want %v", got, tt.wantEnv)
			}
			if got := optConns.Load() > 0; got != tt.wantOpts {
				t.Errorf("option agent contacted = %v, want %v", got, tt.wantOpts)
			}
		})
	}
}

// An agent that cannot be reached does not stop the dial: the password still
// gets its turn.
func TestUnreachableAgentFallsThroughToPassword(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f, err := Dial(context.Background(), urlFor(srv, "/"), WithInsecureHostKey(), WithAgentSocket(filepath.Join(t.TempDir(), "gone")))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

func TestWithIdentityOrderInError(t *testing.T) {
	t.Parallel()
	signer, _ := newKey(t)
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	dir := t.TempDir()
	first, second := filepath.Join(dir, "id_first"), filepath.Join(dir, "id_second")
	_, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(), WithIdentity(first), WithIdentity(second))
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v", err)
	}
	i, j := strings.Index(err.Error(), "id_first"), strings.Index(err.Error(), "id_second")
	if i < 0 || j < i {
		t.Fatalf("err = %v, want id_first before id_second", err)
	}
}

func knownLine(srv *sftptest.Server, key ssh.PublicKey) string {
	return knownhosts.Line([]string{srv.Addr()}, key) + "\n"
}

func TestHostKeyPolicies(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	other, _ := newKey(t)
	file := func(t *testing.T, content string) string {
		p := filepath.Join(t.TempDir(), "known_hosts")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	dialWith := func(opts ...fs.OpenOption) (*FS, error) {
		return Dial(context.Background(), urlFor(srv, "/"), opts...)
	}

	t.Run("strict rejects an unknown host", func(t *testing.T) {
		t.Parallel()
		_, err := dialWith(WithHostKeyPolicy(HostKeyStrict), WithKnownHosts(file(t, "")))
		var he *HostKeyError
		if !errors.As(err, &he) || !errors.Is(err, ErrHostKey) || he.Changed {
			t.Fatalf("err = %v", err)
		}
		if he.Fingerprint != ssh.FingerprintSHA256(srv.HostKey()) {
			t.Fatalf("fingerprint = %q", he.Fingerprint)
		}
	})
	t.Run("strict accepts a listed key", func(t *testing.T) {
		t.Parallel()
		f, err := dialWith(WithHostKeyPolicy(HostKeyStrict), WithKnownHosts(file(t, knownLine(srv, srv.HostKey()))))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	})
	t.Run("strict rejects a mismatch", func(t *testing.T) {
		t.Parallel()
		_, err := dialWith(WithHostKeyPolicy(HostKeyStrict), WithKnownHosts(file(t, knownLine(srv, other.PublicKey()))))
		var he *HostKeyError
		if !errors.As(err, &he) || !he.Changed || len(he.Known) != 1 {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("URL parameters", func(t *testing.T) {
		t.Parallel()
		good := file(t, knownLine(srv, srv.HostKey()))
		f, err := Dial(context.Background(), urlFor(srv, "/")+"?hostkey=strict", WithKnownHosts(good))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		bad := file(t, knownLine(srv, other.PublicKey()))
		_, err = Dial(context.Background(), urlFor(srv, "/"), WithKnownHosts(bad))
		if !errors.Is(err, ErrHostKey) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("accept-new records the key", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "known_hosts")
		f, err := dialWith(WithHostKeyPolicy(HostKeyAcceptNew), WithKnownHosts(p))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		got, err := os.ReadFile(p)
		if err != nil || !strings.HasPrefix(string(got), "|1|") {
			t.Fatalf("known_hosts = %q, %v", got, err)
		}
		g, err := dialWith(WithHostKeyPolicy(HostKeyStrict), WithKnownHosts(p)) // strict now passes
		if err != nil {
			t.Fatalf("strict after accept-new: %v", err)
		}
		_ = g.Close()
	})
	t.Run("accept-new rejects a changed key", func(t *testing.T) {
		t.Parallel()
		p := file(t, knownLine(srv, other.PublicKey()))
		if _, err := dialWith(WithHostKeyPolicy(HostKeyAcceptNew), WithKnownHosts(p)); !errors.Is(err, ErrHostKey) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("callback", func(t *testing.T) {
		t.Parallel()
		var seen ssh.PublicKey
		f, err := dialWith(WithHostKeyCallback(func(_ string, _ net.Addr, k ssh.PublicKey) error { seen = k; return nil }))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if seen == nil || ssh.FingerprintSHA256(seen) != ssh.FingerprintSHA256(srv.HostKey()) {
			t.Fatalf("callback saw %v", seen)
		}
		if _, err := dialWith(WithHostKeyCallback(func(string, net.Addr, ssh.PublicKey) error { return errors.New("denied") })); err == nil {
			t.Fatal("callback rejection ignored")
		}
	})
	t.Run("a nil callback is not insecure", func(t *testing.T) {
		t.Parallel()
		if _, err := dialWith(WithHostKeyCallback(nil), WithHostKeyPolicy(HostKeyStrict), WithKnownHosts(file(t, ""))); !errors.Is(err, ErrHostKey) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("insecure", func(t *testing.T) {
		t.Parallel()
		f, err := dialWith(WithInsecureHostKey())
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		f, err = dialWith(WithHostKeyPolicy(HostKeyInsecure))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	})
}

func TestOpenThroughRegistry(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	found := false
	for _, k := range fs.Kinds() {
		found = found || k == "sftp"
	}
	if !found {
		t.Fatalf("sftp is not registered: %v", fs.Kinds())
	}
	fsys, err := fs.Open(context.Background(), urlFor(srv, "/music"), WithInsecureHostKey(), WithTimeouts(0, 0, 0, -1))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.(*FS).Close() }()
	if fsys.Type() != "sftp" {
		t.Fatalf("Type = %q", fsys.Type())
	}
	if b, err := fsys.ReadFileContext(context.Background(), "a.flac"); err != nil || string(b) != "aaaa" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	// Errors from the registry path are not typed nil.
	if f, err := fs.Open(context.Background(), "sftp://u:p@127.0.0.1:1/", WithInsecureHostKey()); err == nil || f != nil {
		t.Fatalf("Open to a closed port = %v, %v", f, err)
	}
	// An option for another kind is rejected.
	if _, err := fs.Open(context.Background(), urlFor(srv, "/"), nfsOption{}); !errors.Is(err, fs.ErrOptionKind) {
		t.Fatalf("err = %v", err)
	}
	// The scheme is not case sensitive in Dial.
	g, err := Dial(context.Background(), "SFTP"+strings.TrimPrefix(urlFor(srv, "/"), "sftp"), WithInsecureHostKey())
	if err != nil {
		t.Fatal(err)
	}
	_ = g.Close()
}
