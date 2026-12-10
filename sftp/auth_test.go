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
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	pfs "github.com/BeatGlow/fs"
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
	base := []pfs.OpenOption{WithInsecureHostKey(), WithAgent(AgentOff)}

	tests := []struct {
		name string
		url  string
		opts []pfs.OpenOption
		ok   bool
	}{
		{"key option", noPasswordURL(srv, "alice", "/"), []pfs.OpenOption{WithKeyFiles(plain)}, true},
		{"key from URL", noPasswordURL(srv, "alice", "/") + "?keyfile=" + url.QueryEscape(plain), nil, true},
		{"encrypted key with passphrase", noPasswordURL(srv, "alice", "/"), []pfs.OpenOption{WithKeyFiles(enc),
			pfs.WithCredentials(pfs.CredentialsFunc(func(_ context.Context, req pfs.CredentialRequest) (pfs.Credentials, error) {
				if req.Realm != "key:"+ssh.FingerprintSHA256(signer.PublicKey()) || req.URL == nil || req.URL.Scheme != "sftp" || req.URL.User.Username() != "alice" {
					t.Errorf("request = %+v", req)
				}
				return pfs.Credentials{Password: "open sesame"}, nil
			}))}, true},
		{"encrypted key, no provider", noPasswordURL(srv, "alice", "/"), []pfs.OpenOption{WithKeyFiles(enc)}, false},
		{"no key", noPasswordURL(srv, "alice", "/"), nil, false},
		{"password refused by a key-only server", urlFor(srv, "/"), nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := Dial(context.Background(), tt.url, append(append([]pfs.OpenOption{}, base...), tt.opts...)...)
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
	_, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(), WithAgent(AgentOff), WithKeyFiles(missing))
	if !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), "id_missing") {
		t.Fatalf("err = %v", err)
	}
}

func TestCredentialsProviderLogin(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	var mu sync.Mutex
	var reqs []pfs.CredentialRequest
	prov := pfs.CredentialsFunc(func(_ context.Context, req pfs.CredentialRequest) (pfs.Credentials, error) {
		mu.Lock()
		defer mu.Unlock()
		reqs = append(reqs, req)
		return pfs.Credentials{Username: sftptest.DefaultUser, Password: sftptest.DefaultPassword}, nil
	})
	// No user, no password in the URL: the provider supplies both.
	f, err := Dial(context.Background(), noPasswordURL(srv, "", "/"), WithInsecureHostKey(), WithAgent(AgentOff), pfs.WithCredentials(prov))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if len(reqs) != 2 || reqs[0].URL.User.Username() != "" || reqs[1].URL.User.Username() != sftptest.DefaultUser {
		t.Fatalf("requests = %+v", reqs)
	}
	// The provider wins over a password in the URL.
	wrong := url.URL{Scheme: "sftp", User: url.UserPassword(sftptest.DefaultUser, "wrong"), Host: srv.Addr(), Path: "/"}
	g, err := Dial(context.Background(), wrong.String(), WithInsecureHostKey(), WithAgent(AgentOff), pfs.WithCredentials(prov))
	if err != nil {
		t.Fatalf("provider did not override the URL password: %v", err)
	}
	_ = g.Close()
	// A provider that has nothing fails with ErrAuth.
	none := pfs.CredentialsFunc(func(context.Context, pfs.CredentialRequest) (pfs.Credentials, error) {
		return pfs.Credentials{}, pfs.ErrNoCredentials
	})
	if _, err := Dial(context.Background(), noPasswordURL(srv, "", "/"), WithInsecureHostKey(), WithAgent(AgentOff), pfs.WithCredentials(none)); !errors.Is(err, ErrAuth) {
		t.Fatalf("no user: err = %v", err)
	}
	if _, err := Dial(context.Background(), noPasswordURL(srv, sftptest.DefaultUser, "/"), WithInsecureHostKey(), WithAgent(AgentOff), pfs.WithCredentials(none)); !errors.Is(err, ErrAuth) {
		t.Fatalf("no password: err = %v", err)
	}
	// WithUser names the user when the URL does not.
	h, err := Dial(context.Background(), noPasswordURL(srv, "", "/"), WithInsecureHostKey(), WithAgent(AgentOff), WithUser(sftptest.DefaultUser),
		pfs.WithCredentials(pfs.StaticCredentials(pfs.Credentials{Password: sftptest.DefaultPassword})))
	if err != nil {
		t.Fatal(err)
	}
	_ = h.Close()
}

func TestWrongPassword(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	u := url.URL{Scheme: "sftp", User: url.UserPassword(sftptest.DefaultUser, "hunter2-wrong"), Host: srv.Addr(), Path: "/"}
	_, err := Dial(context.Background(), u.String(), WithInsecureHostKey(), WithAgent(AgentOff))
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaks the password: %v", err)
	}
}

func serveAgent(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()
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
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { _ = c.Close() }(); _ = agent.ServeAgent(kr, c) }()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	return sock
}

func withAgentSock(sock string) Option { return func(o *Options) { o.agentSock = sock } }

func TestAgentLogin(t *testing.T) {
	t.Parallel()
	signer, priv := newKey(t)
	sock := serveAgent(t, priv)
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	for _, mode := range []AgentMode{AgentAuto, AgentOn} {
		f, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(), WithAgent(mode), withAgentSock(sock))
		if err != nil {
			t.Fatalf("agent %v: %v", mode, err)
		}
		_ = f.Close()
	}
	// The URL parameter works too.
	f, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/")+"?agent=on&hostkey=accept-new&knownhosts="+url.QueryEscape(filepath.Join(t.TempDir(), "kh")), withAgentSock(sock))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(), WithAgent(AgentOff), withAgentSock(sock)); !errors.Is(err, ErrAuth) {
		t.Fatalf("agent off: err = %v", err)
	}
}

func TestAgentFromEnvironment(t *testing.T) {
	signer, priv := newKey(t)
	t.Setenv("SSH_AUTH_SOCK", serveAgent(t, priv))
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	f, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey())
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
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
	dialWith := func(opts ...pfs.OpenOption) (*FS, error) {
		return Dial(context.Background(), urlFor(srv, "/"), append([]pfs.OpenOption{WithAgent(AgentOff)}, opts...)...)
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
		f, err := Dial(context.Background(), urlFor(srv, "/")+"?knownhosts="+url.QueryEscape(good)+"&hostkey=strict", WithAgent(AgentOff))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		bad := file(t, knownLine(srv, other.PublicKey()))
		_, err = Dial(context.Background(), urlFor(srv, "/")+"?knownhosts="+url.QueryEscape(bad), WithAgent(AgentOff))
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
	for _, k := range pfs.Kinds() {
		found = found || k == "sftp"
	}
	if !found {
		t.Fatalf("sftp is not registered: %v", pfs.Kinds())
	}
	fsys, err := pfs.Open(context.Background(), urlFor(srv, "/music"), WithInsecureHostKey(), WithAgent(AgentOff), WithTimeouts(0, 0, 0, -1))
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
	if f, err := pfs.Open(context.Background(), "sftp://u:p@127.0.0.1:1/", WithInsecureHostKey()); err == nil || f != nil {
		t.Fatalf("Open to a closed port = %v, %v", f, err)
	}
	// An option for another kind is rejected.
	if _, err := pfs.Open(context.Background(), urlFor(srv, "/"), nfsOption{}); !errors.Is(err, pfs.ErrOptionKind) {
		t.Fatalf("err = %v", err)
	}
	// The scheme is not case sensitive in Dial.
	g, err := Dial(context.Background(), "SFTP"+strings.TrimPrefix(urlFor(srv, "/"), "sftp"), WithInsecureHostKey(), WithAgent(AgentOff))
	if err != nil {
		t.Fatal(err)
	}
	_ = g.Close()
}
