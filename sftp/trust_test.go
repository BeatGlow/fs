package sftp

import (
	"context"
	"errors"
	gofs "io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
)

func dialNoHostOpts(srv *sftptest.Server, opts ...fs.OpenOption) (*FS, error) {
	return Dial(context.Background(), urlFor(srv, "/"), append([]fs.OpenOption{WithAgent(AgentOff)}, opts...)...)
}

func TestAcceptNewProvider(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if ok, err := AcceptNew.Trust(ctx, fs.TrustRequest{}); !ok || err != nil {
		t.Fatalf("unknown: %v, %v", ok, err)
	}
	if ok, err := AcceptNew.Trust(ctx, fs.TrustRequest{Changed: true}); ok || err != nil {
		t.Fatalf("changed: %v, %v", ok, err)
	}
}

func TestDefaultTrustOnFirstUse(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	kh := filepath.Join(t.TempDir(), "ssh", "known_hosts")
	f, err := dialNoHostOpts(srv, WithKnownHosts(kh))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	data, err := os.ReadFile(kh)
	if err != nil || !strings.HasPrefix(string(data), "|1|") {
		t.Fatalf("known_hosts = %q, %v", data, err)
	}
	// Second connect: the key is known.
	g, err := dialNoHostOpts(srv, WithKnownHosts(kh))
	if err != nil {
		t.Fatal(err)
	}
	_ = g.Close()
	// A different key for the same host: the default declines a changed key.
	other, _ := newKey(t)
	if err := os.WriteFile(kh, []byte(knownhosts.Line([]string{srv.Addr()}, other.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = dialNoHostOpts(srv, WithKnownHosts(kh))
	var he *HostKeyError
	if !errors.As(err, &he) || !he.Changed {
		t.Fatalf("changed key: err = %v", err)
	}
	if !strings.Contains(err.Error(), kh) {
		t.Fatalf("error does not name the known_hosts line: %v", err)
	}
}

// appFileOf returns the application known_hosts file in dir.
func appFileOf(dir string) string { return filepath.Join(dir, "ssh_known_hosts") }

func TestDefaultKnownHostsLocation(t *testing.T) {
	// Not parallel: the environment and fs.ConfigDir change.
	srv := start(t, testTree(), nil)
	home := t.TempDir()
	t.Setenv("HOME", home)
	varDir := filepath.Join(t.TempDir(), "var")
	old := fs.ConfigDir
	fs.ConfigDir = varDir
	t.Cleanup(func() { fs.ConfigDir = old })

	optDir := filepath.Join(t.TempDir(), "opt")
	envFile := filepath.Join(t.TempDir(), "env", "known_hosts")
	explicit := filepath.Join(t.TempDir(), "explicit")
	tests := []struct {
		name string
		env  string
		opts []fs.OpenOption
		want string
	}{
		{name: "fs.ConfigDir", want: appFileOf(varDir)},
		{name: "WithConfigDir", opts: []fs.OpenOption{fs.WithConfigDir(optDir)}, want: appFileOf(optDir)},
		{name: "WithConfigDir empty restores ConfigDir", opts: []fs.OpenOption{fs.WithConfigDir(optDir), fs.WithConfigDir("")}, want: appFileOf(varDir)},
		{name: "environment beats the config dir", env: envFile, opts: []fs.OpenOption{fs.WithConfigDir(optDir)}, want: envFile},
		{name: "WithKnownHosts beats the environment", env: envFile, opts: []fs.OpenOption{WithKnownHosts(explicit)}, want: explicit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvKnownHostsFile, tt.env)
			for _, p := range []string{appFileOf(varDir), appFileOf(optDir), envFile, explicit} {
				_ = os.Remove(p)
			}
			f, err := dialNoHostOpts(srv, tt.opts...)
			if err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			for _, p := range []string{appFileOf(varDir), appFileOf(optDir), envFile, explicit} {
				data, err := os.ReadFile(p)
				switch {
				case p == tt.want && (err != nil || len(data) == 0):
					t.Errorf("%s = %q, %v; want the recorded key", p, data, err)
				case p != tt.want && !errors.Is(err, gofs.ErrNotExist):
					t.Errorf("%s was written (%v)", p, err)
				}
			}
			if _, err := os.Stat(filepath.Join(home, ".ssh", "known_hosts")); !errors.Is(err, gofs.ErrNotExist) {
				t.Fatalf("~/.ssh/known_hosts was created: %v", err)
			}
		})
	}
}

func TestDefaultKnownHostsWithoutConfigDir(t *testing.T) {
	// Not parallel: the environment and fs.ConfigDir change.
	srv := start(t, testTree(), nil)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(EnvKnownHostsFile, "")
	old := fs.ConfigDir
	fs.ConfigDir = ""
	t.Cleanup(func() { fs.ConfigDir = old })
	// Nowhere to record the key: trust on first use cannot keep it, so the
	// connection fails rather than accepting a key it would forget.
	if _, err := dialNoHostOpts(srv); err == nil || !strings.Contains(err.Error(), "no config directory") {
		t.Fatalf("err = %v, want a missing config directory", err)
	}
}

func TestApplicationTrustProvider(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	other, _ := newKey(t)
	var reqs []fs.TrustRequest
	answer := false
	helper := fs.NewHelper(fs.Helper{
		Credentials: func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
			return fs.Credentials{Username: sftptest.DefaultUser, Password: sftptest.DefaultPassword}, nil
		},
		Trust: func(_ context.Context, req fs.TrustRequest) (bool, error) {
			reqs = append(reqs, req)
			return answer, nil
		},
	})
	kh := filepath.Join(t.TempDir(), "known_hosts")
	open := func(opts ...fs.OpenOption) (*FS, error) {
		return Dial(context.Background(), noPasswordURL(srv, "", "/"),
			append([]fs.OpenOption{WithAgent(AgentOff), WithKnownHosts(kh), fs.WithCredentials(helper)}, opts...)...)
	}

	// The application declines an unknown host; nothing is recorded.
	if _, err := open(); !errors.Is(err, ErrHostKey) {
		t.Fatalf("declined: err = %v", err)
	}
	if len(reqs) != 1 || reqs[0].Changed || reqs[0].Type != "ssh-ed25519" || reqs[0].Fingerprint != ssh.FingerprintSHA256(srv.HostKey()) ||
		reqs[0].URL == nil || reqs[0].URL.Scheme != "sftp" {
		t.Fatalf("requests = %+v", reqs)
	}
	if data, _ := os.ReadFile(kh); len(data) != 0 {
		t.Fatalf("a declined key was recorded: %q", data)
	}
	// It accepts: recorded, and the next connect does not ask.
	answer = true
	f, err := open()
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	n := len(reqs)
	g, err := open()
	if err != nil {
		t.Fatal(err)
	}
	_ = g.Close()
	if len(reqs) != n {
		t.Fatal("asked about a key that is on file")
	}
	// Changed key: asked with Changed, and an accept replaces the line.
	if err := os.WriteFile(kh, []byte(knownhosts.Line([]string{srv.Addr()}, other.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	answer = false
	if _, err := open(); !errors.Is(err, ErrHostKey) || !reqs[len(reqs)-1].Changed {
		t.Fatalf("changed, declined: err = %v", err)
	}
	answer = true
	h, err := open()
	if err != nil {
		t.Fatal(err)
	}
	_ = h.Close()
	if data, _ := os.ReadFile(kh); strings.Count(string(data), "\n") != 1 || strings.Contains(string(data), ssh.FingerprintSHA256(other.PublicKey())) {
		t.Fatalf("known_hosts = %q", data)
	}
	// Strict ignores the application, and accept-new overrides it.
	if err := os.WriteFile(kh, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n = len(reqs)
	if _, err := open(WithHostKeyPolicy(HostKeyStrict)); !errors.Is(err, ErrHostKey) {
		t.Fatalf("strict: err = %v", err)
	}
	k, err := open(WithHostKeyPolicy(HostKeyAcceptNew))
	if err != nil {
		t.Fatal(err)
	}
	_ = k.Close()
	if len(reqs) != n {
		t.Fatal("strict or accept-new asked the application")
	}
}

func TestTrustFingerprintPin(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	asked := false
	helper := fs.NewHelper(fs.Helper{Trust: func(context.Context, fs.TrustRequest) (bool, error) { asked = true; return false, nil }})
	opts := func(extra ...fs.OpenOption) []fs.OpenOption {
		return append([]fs.OpenOption{WithKnownHosts(kh), WithHostKeyPolicy(HostKeyStrict)}, extra...)
	}
	f, err := dialNoHostOpts(srv, opts(fs.TrustFingerprints(ssh.FingerprintSHA256(srv.HostKey())), fs.WithCredentials(helper))...)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if asked {
		t.Fatal("a pinned key was asked about")
	}
	if _, err := dialNoHostOpts(srv, opts(fs.TrustFingerprints("SHA256:"+strings.Repeat("A", 43)))...); !errors.Is(err, ErrHostKey) {
		t.Fatalf("wrong pin: err = %v", err)
	}
}

func TestWithTrustAndManagedStore(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	store := KnownHosts(kh, AcceptNew)
	f, err := dialNoHostOpts(srv, WithTrust(store))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	es, err := store.TrustEntries(context.Background())
	if err != nil || len(es) != 1 || es[0].Host != "" || es[0].Fingerprint != ssh.FingerprintSHA256(srv.HostKey()) {
		t.Fatalf("entries = %+v, %v", es, err)
	}
	if err := store.RemoveTrust(context.Background(), es[0].ID); err != nil {
		t.Fatal(err)
	}
	if es, _ = store.TrustEntries(context.Background()); len(es) != 0 {
		t.Fatalf("entries after remove = %+v", es)
	}
	// Strict store: nothing on file, so the connection fails.
	if _, err := dialNoHostOpts(srv, WithTrust(KnownHosts(kh, nil))); !errors.Is(err, ErrHostKey) {
		t.Fatalf("err = %v", err)
	}
	// Insecure beats WithTrust.
	g, err := dialNoHostOpts(srv, WithTrust(KnownHosts(kh, nil)), WithInsecureHostKey())
	if err != nil {
		t.Fatal(err)
	}
	_ = g.Close()
}

func TestKeyProviderLogin(t *testing.T) {
	t.Parallel()
	signer, priv := newKey(t)
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	var asked atomic.Int32
	helper := fs.NewHelper(fs.Helper{
		Keys: func(_ context.Context, u *url.URL) ([]fs.Key, error) {
			asked.Add(1)
			if u.User.Username() != "alice" || u.Scheme != "sftp" {
				t.Errorf("Keys URL = %v", u)
			}
			return []fs.Key{{Signer: priv}}, nil
		},
	})
	f, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(), WithAgent(AgentOff), fs.WithCredentials(helper))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if asked.Load() == 0 {
		t.Fatal("key provider not called")
	}
}
