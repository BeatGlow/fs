package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	pfs "personal/fs"
	"personal/fs/internal/logx"
	"personal/fs/sftp/internal/client"
	"personal/fs/sftp/internal/sftptest"
)

func tree() fstest.MapFS {
	return fstest.MapFS{"hello.txt": {Data: []byte("hello"), Mode: 0o644}}
}

func newServer(t *testing.T, o *sftptest.Options) *sftptest.Server {
	t.Helper()
	return sftptest.NewServer(t, tree(), o)
}

// baseConfig returns a config that logs in to srv with the default password
// and accepts any host key.
func baseConfig(srv *sftptest.Server) Config {
	return Config{
		Addr:     srv.Addr(),
		User:     sftptest.DefaultUser,
		Password: sftptest.DefaultPassword,
		Policy:   HostKeyInsecure,
		Agent:    AgentOff,
	}
}

func dial(t *testing.T, cfg Config) *Session {
	t.Helper()
	s, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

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

func TestDialPasswordAndRead(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	s := dial(t, baseConfig(srv))
	cn, err := s.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cn.Gen != 1 || cn.Info.Version != 3 {
		t.Fatalf("Gen = %d, version %d", cn.Gen, cn.Info.Version)
	}
	h, err := cn.Client.Open(context.Background(), "/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, err := cn.Client.Read(context.Background(), h, 0, 100)
	if err != nil || string(b) != "hello" {
		t.Fatalf("Read = %q, %v", b, err)
	}
}

func TestDialErrors(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	tests := []struct {
		name string
		mut  func(*Config)
		want error
		text string
	}{
		{"no user", func(c *Config) { c.User = "" }, nil, "no user name"},
		{"no addr", func(c *Config) { c.Addr = "" }, nil, "no server address"},
		{"wrong password", func(c *Config) { c.Password = "nope" }, ErrAuth, ""},
		{"wrong user", func(c *Config) { c.User = "mallory" }, ErrAuth, ""},
		{"no method", func(c *Config) { c.Password = "" }, ErrAuth, "no authentication method"},
		{"dialer error", func(c *Config) {
			c.Dialer = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("boom") }
		}, nil, "boom"},
		{"agent on without socket", func(c *Config) { c.Agent = AgentOn }, nil, "SSH_AUTH_SOCK"},
		{"agent on unreachable", func(c *Config) { c.Agent = AgentOn; c.AgentSock = filepath.Join(t.TempDir(), "nope") }, nil, "ssh-agent"},
		{"known_hosts missing", func(c *Config) {
			c.Policy = HostKeyStrict
			c.KnownHosts = []string{filepath.Join(t.TempDir(), "nope")}
		}, nil, "known_hosts"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := baseConfig(srv)
			tt.mut(&cfg)
			_, err := Dial(context.Background(), cfg)
			if err == nil {
				t.Fatal("Dial succeeded")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if tt.text != "" && !strings.Contains(err.Error(), tt.text) {
				t.Fatalf("err = %v, want text %q", err, tt.text)
			}
			if strings.Contains(err.Error(), "nope") && tt.name == "wrong password" {
				t.Fatalf("error leaks the password: %v", err)
			}
		})
	}
}

func TestDialCanceled(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Dial(ctx, baseConfig(srv)); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestDialTimeoutOnSilentServer(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer func() { _ = c.Close() }()
			time.Sleep(2 * time.Second) // never speaks SSH
		}
	}()
	cfg := Config{Addr: ln.Addr().String(), User: "u", Password: "p", Policy: HostKeyInsecure, Agent: AgentOff, DialTimeout: 150 * time.Millisecond}
	start := time.Now()
	_, err = Dial(context.Background(), cfg)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestVersionMismatchIsPermanent(t *testing.T) {
	t.Parallel()
	srv := newServer(t, &sftptest.Options{Version: 4})
	_, err := Dial(context.Background(), baseConfig(srv))
	if !errors.Is(err, client.ErrVersion) {
		t.Fatalf("err = %v, want ErrVersion", err)
	}
	if !permanent(err) {
		t.Fatal("version error should be permanent")
	}
}

func TestKeyFileAuth(t *testing.T) {
	t.Parallel()
	signer, priv := newKey(t)
	plain := writeKey(t, priv, "")
	enc := writeKey(t, priv, "s3cret")
	srv := newServer(t, &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})

	passphrase := func(want string) pfs.CredentialsProvider {
		return pfs.CredentialsFunc(func(_ context.Context, req pfs.CredentialRequest) (pfs.Credentials, error) {
			if req.Realm != "key:"+enc {
				t.Errorf("realm = %q", req.Realm)
			}
			return pfs.Credentials{Password: want}, nil
		})
	}
	tests := []struct {
		name    string
		files   []string
		creds   pfs.CredentialsProvider
		wantErr string
	}{
		{"plain key", []string{plain}, nil, ""},
		{"encrypted key and passphrase", []string{enc}, passphrase("s3cret"), ""},
		{"encrypted key, wrong passphrase", []string{enc}, passphrase("bad"), "wrong passphrase"},
		{"encrypted key, no provider", []string{enc}, nil, "no credentials provider"},
		{"missing file", []string{filepath.Join(t.TempDir(), "absent")}, nil, "absent"},
		{"bad file skipped, good used", []string{filepath.Join(t.TempDir(), "absent"), plain}, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := baseConfig(srv)
			cfg.Password, cfg.KeyFiles, cfg.Creds = "", tt.files, tt.creds
			s, err := Dial(context.Background(), cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				_ = s.Close()
				return
			}
			if err == nil {
				_ = s.Close()
				t.Fatal("Dial succeeded")
			}
			if !errors.Is(err, ErrAuth) && !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// serveAgent runs an in-process ssh-agent holding key on a unix socket.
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

func TestAgentAuth(t *testing.T) {
	t.Parallel()
	signer, priv := newKey(t)
	sock := serveAgent(t, priv)
	srv := newServer(t, &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})

	for _, mode := range []AgentMode{AgentAuto, AgentOn} {
		cfg := baseConfig(srv)
		cfg.Password, cfg.Agent, cfg.AgentSock = "", mode, sock
		s, err := Dial(context.Background(), cfg)
		if err != nil {
			t.Fatalf("mode %v: %v", mode, err)
		}
		_ = s.Close()
	}
	// Auto with an unreachable agent falls through to the password.
	pw := newServer(t, nil)
	cfg := baseConfig(pw)
	cfg.Agent, cfg.AgentSock = AgentAuto, filepath.Join(t.TempDir(), "gone")
	dial(t, cfg)
	// Off never contacts the agent, so the key server rejects the login.
	cfg = baseConfig(srv)
	cfg.Password, cfg.Agent, cfg.AgentSock = "", AgentOff, sock
	if _, err := Dial(context.Background(), cfg); err == nil {
		t.Fatal("login without agent succeeded")
	}
}

func TestCredentialsProvider(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	var mu sync.Mutex
	var reqs []pfs.CredentialRequest
	answers := []string{"wrong", "also wrong", sftptest.DefaultPassword}
	cfg := baseConfig(srv)
	cfg.Password, cfg.Kind = "", "sftp"
	cfg.Creds = pfs.CredentialsFunc(func(_ context.Context, req pfs.CredentialRequest) (pfs.Credentials, error) {
		mu.Lock()
		defer mu.Unlock()
		reqs = append(reqs, req)
		return pfs.Credentials{Password: answers[len(reqs)-1]}, nil
	})
	dial(t, cfg)
	if len(reqs) != 3 {
		t.Fatalf("provider called %d times, want 3", len(reqs))
	}
	for i, r := range reqs {
		if r.Attempt != i+1 || r.URL == nil || r.URL.Scheme != "sftp" || r.URL.User.Username() != sftptest.DefaultUser || r.URL.Host != srv.Addr() {
			t.Errorf("request %d = %+v", i, r)
		}
	}
}

func TestCredentialsGiveUp(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	tests := []struct {
		name  string
		creds pfs.CredentialsProvider
		pw    string
		want  string
	}{
		{"no credentials", pfs.CredentialsFunc(func(context.Context, pfs.CredentialRequest) (pfs.Credentials, error) {
			return pfs.Credentials{}, pfs.ErrNoCredentials
		}), "", "no credentials"},
		{"provider error", pfs.CredentialsFunc(func(context.Context, pfs.CredentialRequest) (pfs.Credentials, error) {
			return pfs.Credentials{}, errors.New("keychain locked")
		}), "", "keychain locked"},
		{"always wrong", pfs.CredentialsFunc(func(context.Context, pfs.CredentialRequest) (pfs.Credentials, error) {
			return pfs.Credentials{Password: "x"}, nil
		}), "", "authentication failed"},
		{"static is used once", nil, "wrong", "rejected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := baseConfig(srv)
			cfg.Creds, cfg.Password = tt.creds, tt.pw
			_, err := Dial(context.Background(), cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestInteractiveAnswers(t *testing.T) {
	t.Parallel()
	a := &auth{cfg: &Config{Password: "pw"}, ctx: context.Background()}
	got, err := a.interactive("n", "i", []string{"Password: ", "Name: "}, []bool{false, true})
	if err != nil || len(got) != 2 || got[0] != "pw" || got[1] != "" {
		t.Fatalf("answers = %q, %v", got, err)
	}
	if got, err := a.interactive("", "", nil, nil); got != nil || err != nil {
		t.Fatalf("no questions: %v, %v", got, err)
	}
	// A rejected password is not offered twice.
	if _, err := a.interactive("", "", []string{"p"}, []bool{false}); !errors.Is(err, ErrAuth) {
		t.Fatalf("second attempt err = %v", err)
	}
}

func TestHostKeyPolicies(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	other, _ := newKey(t)
	line := func(key ssh.PublicKey) string { return knownhosts.Line([]string{srv.Addr()}, key) + "\n" }
	write := func(t *testing.T, content string) string {
		p := filepath.Join(t.TempDir(), "known_hosts")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fp := ssh.FingerprintSHA256(srv.HostKey())

	t.Run("strict unknown", func(t *testing.T) {
		t.Parallel()
		cfg := baseConfig(srv)
		cfg.Policy, cfg.KnownHosts = HostKeyStrict, []string{write(t, "")}
		_, err := Dial(context.Background(), cfg)
		var he *HostKeyError
		if !errors.As(err, &he) || !errors.Is(err, ErrHostKey) {
			t.Fatalf("err = %v, want *HostKeyError", err)
		}
		if he.Changed || he.Revoked || he.Fingerprint != fp || he.KeyType != "ssh-ed25519" || he.Host != srv.Addr() {
			t.Fatalf("HostKeyError = %+v", he)
		}
		if !strings.Contains(he.Error(), "not in known_hosts") {
			t.Fatalf("message = %q", he.Error())
		}
	})
	t.Run("strict known", func(t *testing.T) {
		t.Parallel()
		cfg := baseConfig(srv)
		cfg.Policy, cfg.KnownHosts = HostKeyStrict, []string{write(t, line(srv.HostKey()))}
		dial(t, cfg)
	})
	t.Run("strict changed", func(t *testing.T) {
		t.Parallel()
		cfg := baseConfig(srv)
		cfg.Policy, cfg.KnownHosts = HostKeyStrict, []string{write(t, line(other.PublicKey()))}
		_, err := Dial(context.Background(), cfg)
		var he *HostKeyError
		if !errors.As(err, &he) || !he.Changed || len(he.Known) != 1 || he.Known[0] != ssh.FingerprintSHA256(other.PublicKey()) {
			t.Fatalf("err = %v (%+v)", err, he)
		}
		if !strings.Contains(err.Error(), "changed") {
			t.Fatalf("message = %q", err)
		}
	})
	t.Run("strict revoked", func(t *testing.T) {
		t.Parallel()
		cfg := baseConfig(srv)
		cfg.Policy, cfg.KnownHosts = HostKeyStrict, []string{write(t, "@revoked "+line(srv.HostKey()))}
		_, err := Dial(context.Background(), cfg)
		var he *HostKeyError
		if !errors.As(err, &he) || !he.Revoked || !strings.Contains(err.Error(), "revoked") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("accept-new writes the file", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "sub", "known_hosts") // directory does not exist yet
		cfg := baseConfig(srv)
		cfg.Policy, cfg.KnownHosts = HostKeyAcceptNew, []string{p}
		s := dial(t, cfg)
		_ = s.Close()
		got, err := os.ReadFile(p)
		if err != nil || string(got) != line(srv.HostKey()) {
			t.Fatalf("known_hosts = %q, %v", got, err)
		}
		// The recorded key now satisfies strict.
		cfg.Policy = HostKeyStrict
		dial(t, cfg)
		// And a second accept-new connection does not add a duplicate.
		cfg.Policy = HostKeyAcceptNew
		dial(t, cfg)
		got, _ = os.ReadFile(p)
		if bytes.Count(got, []byte("\n")) != 1 {
			t.Fatalf("known_hosts has duplicate lines: %q", got)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v, %v", fi.Mode(), err)
		}
	})
	t.Run("accept-new rejects a changed key", func(t *testing.T) {
		t.Parallel()
		p := write(t, line(other.PublicKey()))
		cfg := baseConfig(srv)
		cfg.Policy, cfg.KnownHosts = HostKeyAcceptNew, []string{p}
		_, err := Dial(context.Background(), cfg)
		var he *HostKeyError
		if !errors.As(err, &he) || !he.Changed {
			t.Fatalf("err = %v", err)
		}
		if got, _ := os.ReadFile(p); string(got) != line(other.PublicKey()) {
			t.Fatalf("file was modified: %q", got)
		}
	})
	t.Run("callback replaces the policy", func(t *testing.T) {
		t.Parallel()
		var seen string
		cfg := baseConfig(srv)
		cfg.Policy = HostKeyStrict
		cfg.KnownHosts = []string{filepath.Join(t.TempDir(), "never read")}
		cfg.HostKeyCallback = func(_ string, _ net.Addr, k ssh.PublicKey) error {
			seen = ssh.FingerprintSHA256(k)
			return nil
		}
		dial(t, cfg)
		if seen != fp {
			t.Fatalf("callback saw %q, want %q", seen, fp)
		}
		cfg.HostKeyCallback = func(string, net.Addr, ssh.PublicKey) error { return errors.New("no way") }
		if _, err := Dial(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "no way") {
			t.Fatalf("err = %v", err)
		}
	})
}

// TestHostKeyHomeDefault changes HOME, so it does not run in parallel.
func TestHostKeyHomeDefault(t *testing.T) {
	srv := newServer(t, nil)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	line := knownhosts.Line([]string{srv.Addr()}, srv.HostKey()) + "\n"
	if err := os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig(srv)
	cfg.Policy = HostKeyStrict
	dial(t, cfg)
}

func TestKnownAlgorithms(t *testing.T) {
	t.Parallel()
	ed, _ := newKey(t)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := ssh.NewSignerFromKey(rk)
	if err != nil {
		t.Fatal(err)
	}
	const addr = "127.0.0.1:2222"
	file := filepath.Join(t.TempDir(), "kh")
	content := knownhosts.Line([]string{addr}, rs.PublicKey()) + "\n" + knownhosts.Line([]string{addr}, ed.PublicKey()) + "\n"
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	check, err := knownhosts.New(file)
	if err != nil {
		t.Fatal(err)
	}
	got := knownAlgorithms(check, addr)
	want := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoED25519}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("algorithms = %v, want %v", got, want)
	}
	if got := knownAlgorithms(check, "127.0.0.1:9"); got != nil {
		t.Fatalf("unknown host: %v", got)
	}
}

func TestReconnect(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	cfg := baseConfig(srv)
	cfg.RetryTimeout = 5 * time.Second
	s := dial(t, cfg)
	c1, err := s.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Current(); got != c1 {
		t.Fatalf("Current = %v, want %v", got, c1)
	}
	srv.DropConnections()
	select {
	case <-c1.Client.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("client did not notice the dropped connection")
	}
	if !c1.Dead() || s.Current() != nil {
		t.Fatal("dead connection still current")
	}
	c2, err := s.Conn(context.Background())
	if err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	if c2.Gen != 2 || c2 == c1 {
		t.Fatalf("Gen = %d", c2.Gen)
	}
	s.Invalidate(c2)
	c3, err := s.Conn(context.Background())
	if err != nil || c3.Gen != 3 {
		t.Fatalf("after Invalidate: %v, %v", c3, err)
	}
}

func TestReconnectDisabled(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	s := dial(t, baseConfig(srv)) // RetryTimeout zero
	c1, _ := s.Conn(context.Background())
	srv.Close()
	<-c1.Client.Done()
	_, err := s.Conn(context.Background())
	if err == nil || !strings.Contains(err.Error(), "reconnecting is disabled") {
		t.Fatalf("err = %v", err)
	}
}

func TestReconnectRetriesUntilServerReturns(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	var failures atomic.Int32 // dial attempts that still fail
	cfg := baseConfig(srv)
	cfg.RetryTimeout = 10 * time.Second
	cfg.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if failures.Add(-1) >= 0 {
			return nil, errors.New("connection refused")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	failures.Store(0)
	s := dial(t, cfg)
	c1, _ := s.Conn(context.Background())
	failures.Store(3)
	srv.DropConnections()
	<-c1.Client.Done()
	c2, err := s.Conn(context.Background())
	if err != nil || c2.Gen != 2 {
		t.Fatalf("Conn = %v, %v", c2, err)
	}
	if failures.Load() > -1 {
		t.Fatalf("failures left = %d: the dialer was not retried", failures.Load())
	}
}

func TestReconnectGivesUpOnPermanentError(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	other, _ := newKey(t)
	cfg := baseConfig(srv)
	cfg.RetryTimeout = time.Minute
	calls := 0
	cfg.HostKeyCallback = func(string, net.Addr, ssh.PublicKey) error {
		calls++
		if calls > 1 {
			return &HostKeyError{Host: "h", Changed: true, Known: []string{ssh.FingerprintSHA256(other.PublicKey())}}
		}
		return nil
	}
	s := dial(t, cfg)
	c1, _ := s.Conn(context.Background())
	srv.DropConnections()
	<-c1.Client.Done()
	start := time.Now()
	_, err := s.Conn(context.Background())
	if !errors.Is(err, ErrHostKey) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("retried a permanent error for %v", time.Since(start))
	}
}

func TestReconnectHonoursContext(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	var refuse atomic.Bool
	cfg := baseConfig(srv)
	cfg.RetryTimeout = time.Minute
	cfg.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if refuse.Load() {
			return nil, errors.New("refused")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	s := dial(t, cfg)
	c1, _ := s.Conn(context.Background())
	refuse.Store(true)
	srv.DropConnections()
	<-c1.Client.Done()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := s.Conn(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestClose(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	cfg := baseConfig(srv)
	cfg.KeepAlive = 10 * time.Millisecond
	s, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := s.Conn(context.Background())
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if !c.Dead() {
		t.Fatal("connection alive after Close")
	}
	if _, err := s.Conn(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Conn after Close = %v", err)
	}
	if s.Current() != nil {
		t.Fatal("Current after Close")
	}
}

func TestKeepAliveKeepsHealthyConnection(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	cfg := baseConfig(srv)
	cfg.KeepAlive = 20 * time.Millisecond
	s := dial(t, cfg)
	c, _ := s.Conn(context.Background())
	time.Sleep(250 * time.Millisecond) // a dozen keepalives
	if c.Dead() {
		t.Fatalf("keepalive killed a healthy connection: %v", c.Client.Err())
	}
}

// stallConn is a net.Conn that can be made to swallow what it receives,
// which makes a peer that is alive at the TCP level but never answers.
type stallConn struct {
	net.Conn
	stalled atomic.Bool
}

func (c *stallConn) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		if err != nil || !c.stalled.Load() {
			return n, err
		}
	}
}

func TestKeepAliveDetectsSilentPeer(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	var sc atomic.Pointer[stallConn]
	cfg := baseConfig(srv)
	cfg.KeepAlive = 50 * time.Millisecond
	cfg.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		w := &stallConn{Conn: c}
		sc.Store(w)
		return w, nil
	}
	s := dial(t, cfg)
	c, _ := s.Conn(context.Background())
	sc.Load().stalled.Store(true)
	select {
	case <-c.Client.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("keepalive did not notice a peer that stopped answering")
	}
}

func TestLogging(t *testing.T) {
	t.Parallel()
	const secret = "hunter2-secret"
	srv := newServer(t, &sftptest.Options{Users: map[string]string{"user": secret}})
	var buf syncBuffer
	cfg := baseConfig(srv)
	cfg.Password = secret
	cfg.Logger = logx.New(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	s := dial(t, cfg)
	_ = s.Close()
	out := buf.String()
	for _, want := range []string{"sftp connected", "host key verification is disabled"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, secret) {
		t.Errorf("log leaks the password:\n%s", out)
	}
}

func TestNoLoggerIsSilent(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	cfg := baseConfig(srv) // zero Logger
	s := dial(t, cfg)
	_ = s.Close()
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestEnumText(t *testing.T) {
	t.Parallel()
	for _, p := range []HostKeyPolicy{HostKeyStrict, HostKeyAcceptNew, HostKeyInsecure} {
		b, _ := p.MarshalText()
		var got HostKeyPolicy
		err := got.UnmarshalText(b)
		if p == HostKeyInsecure {
			if err == nil {
				t.Errorf("insecure parsed from text")
			}
			continue
		}
		if err != nil || got != p {
			t.Errorf("round trip %v: %v, %v", p, got, err)
		}
	}
	var p HostKeyPolicy
	if err := p.UnmarshalText([]byte("lax")); err == nil {
		t.Error("lax accepted")
	}
	if HostKeyPolicy(9).String() == "" || AgentMode(9).String() == "" {
		t.Error("String of unknown value is empty")
	}
	for _, m := range []AgentMode{AgentAuto, AgentOn, AgentOff} {
		b, _ := m.MarshalText()
		var got AgentMode
		if err := got.UnmarshalText(b); err != nil || got != m {
			t.Errorf("round trip %v: %v, %v", m, got, err)
		}
	}
	var m AgentMode
	if err := m.UnmarshalText([]byte("maybe")); err == nil {
		t.Error("maybe accepted")
	}
}
