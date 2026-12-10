package session

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
)

func trustCfg(srv *sftptest.Server, files []string, ask pfs.TrustProvider) Config {
	cfg := baseConfig(srv)
	cfg.Policy = HostKeyDefault
	cfg.Trust = NewKnownHosts(files, ask)
	return cfg
}

var acceptAll = pfs.TrustFunc(func(context.Context, pfs.TrustRequest) (bool, error) { return true, nil })

func canceledCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestHostKeyTrust(t *testing.T) {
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

	t.Run("unknown host, nil ask", func(t *testing.T) {
		t.Parallel()
		_, err := Dial(context.Background(), trustCfg(srv, []string{write(t, "")}, nil))
		var he *HostKeyError
		if !errors.As(err, &he) || !errors.Is(err, ErrHostKey) {
			t.Fatalf("err = %v, want *HostKeyError", err)
		}
		if he.Changed || he.Revoked || he.Fingerprint != fp || he.KeyType != "ssh-ed25519" || he.Host != srv.Addr() {
			t.Fatalf("HostKeyError = %+v", he)
		}
		if !strings.Contains(he.Error(), "not accepted") {
			t.Fatalf("message = %q", he.Error())
		}
	})
	t.Run("listed key is accepted without asking", func(t *testing.T) {
		t.Parallel()
		ask := pfs.TrustFunc(func(context.Context, pfs.TrustRequest) (bool, error) { t.Error("asked"); return false, nil })
		dial(t, trustCfg(srv, []string{write(t, line(srv.HostKey()))}, ask))
	})
	t.Run("changed key, nil ask", func(t *testing.T) {
		t.Parallel()
		p := write(t, line(other.PublicKey()))
		_, err := Dial(context.Background(), trustCfg(srv, []string{p}, nil))
		var he *HostKeyError
		if !errors.As(err, &he) || !he.Changed || len(he.Known) != 1 || he.Known[0] != ssh.FingerprintSHA256(other.PublicKey()) {
			t.Fatalf("err = %v (%+v)", err, he)
		}
		if len(he.Lines) != 1 || !strings.HasPrefix(he.Lines[0], p+":1") || !strings.Contains(err.Error(), "changed") {
			t.Fatalf("lines = %v, message %q", he.Lines, err)
		}
	})
	t.Run("revoked", func(t *testing.T) {
		t.Parallel()
		_, err := Dial(context.Background(), trustCfg(srv, []string{write(t, "@revoked "+line(srv.HostKey()))}, acceptAll))
		var he *HostKeyError
		if !errors.As(err, &he) || !he.Revoked || !strings.Contains(err.Error(), "revoked") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("ask sees the request and accept appends a hashed line", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "sub", "known_hosts") // neither directory nor file exist
		var got pfs.TrustRequest
		ask := pfs.TrustFunc(func(_ context.Context, req pfs.TrustRequest) (bool, error) { got = req; return true, nil })
		s := dial(t, trustCfg(srv, []string{p}, ask))
		_ = s.Close()
		if got.Changed || got.Type != "ssh-ed25519" || got.Fingerprint != fp || got.Reason != "unknown host key" ||
			!bytes.Equal(got.Raw, srv.HostKey().Marshal()) || got.URL == nil || got.URL.Host != srv.Addr() || got.URL.User.Username() != sftptest.DefaultUser {
			t.Fatalf("request = %+v", got)
		}
		if _, hasPw := got.URL.User.Password(); hasPw {
			t.Fatal("request URL carries a password")
		}
		data, err := os.ReadFile(p)
		if err != nil || !strings.HasPrefix(string(data), "|1|") || strings.Contains(string(data), "127.0.0.1") || strings.Count(string(data), "\n") != 1 {
			t.Fatalf("known_hosts = %q, %v", data, err)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v", fi.Mode())
		}
		if fi, _ := os.Stat(filepath.Dir(p)); fi.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode = %v", fi.Mode())
		}
		// The recorded key now satisfies a provider that never accepts, and is not added twice.
		dial(t, trustCfg(srv, []string{p}, nil))
		dial(t, trustCfg(srv, []string{p}, acceptAll))
		if data, _ = os.ReadFile(p); strings.Count(string(data), "\n") != 1 {
			t.Fatalf("duplicate lines: %q", data)
		}
	})
	t.Run("changed key: ask sees Changed, decline keeps the file", func(t *testing.T) {
		t.Parallel()
		p := write(t, "# mine\n"+line(other.PublicKey()))
		var got pfs.TrustRequest
		ask := pfs.TrustFunc(func(_ context.Context, req pfs.TrustRequest) (bool, error) { got = req; return false, nil })
		_, err := Dial(context.Background(), trustCfg(srv, []string{p}, ask))
		if !errors.Is(err, ErrHostKey) || !got.Changed || got.Reason != "host key changed" {
			t.Fatalf("err = %v, request %+v", err, got)
		}
		if data, _ := os.ReadFile(p); string(data) != "# mine\n"+line(other.PublicKey()) {
			t.Fatalf("file changed: %q", data)
		}
	})
	t.Run("changed key: accept replaces only that host", func(t *testing.T) {
		t.Parallel()
		keep := "example.org " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.PublicKey()))) + "\n"
		p := write(t, "# top\n"+keep+line(other.PublicKey()))
		dial(t, trustCfg(srv, []string{p}, acceptAll))
		data, _ := os.ReadFile(p)
		if !strings.HasPrefix(string(data), "# top\n"+keep) || strings.Contains(string(data), srv.Addr()) || strings.Count(string(data), "\n") != 3 {
			t.Fatalf("file = %q", data)
		}
		dial(t, trustCfg(srv, []string{p}, nil)) // the new key is on file
	})
	t.Run("ask error", func(t *testing.T) {
		t.Parallel()
		ask := pfs.TrustFunc(func(context.Context, pfs.TrustRequest) (bool, error) { return false, errors.New("no UI") })
		if _, err := Dial(context.Background(), trustCfg(srv, []string{write(t, "")}, ask)); err == nil || !strings.Contains(err.Error(), "no UI") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("pins are accepted before asking", func(t *testing.T) {
		t.Parallel()
		cfg := trustCfg(srv, []string{write(t, line(other.PublicKey()))}, nil)
		cfg.Pins = []string{fp}
		dial(t, cfg)
		cfg.Pins = []string{ssh.FingerprintSHA256(other.PublicKey())}
		if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrHostKey) {
			t.Fatalf("wrong pin: err = %v", err)
		}
	})
	t.Run("callback replaces the policy", func(t *testing.T) {
		t.Parallel()
		var seen string
		cfg := baseConfig(srv)
		cfg.Policy = HostKeyDefault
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

func TestKnownHostsManagement(t *testing.T) {
	t.Parallel()
	k1, _ := newKey(t)
	k2, _ := newKey(t)
	k3, _ := newKey(t)
	auth := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
	hashed := knownhosts.HashHostname("secret.example")
	content := "# comment\n" +
		"alpha.example " + auth(k1.PublicKey()) + "\n" +
		"\n" +
		hashed + " " + auth(k2.PublicKey()) + "\n" +
		"@revoked beta.example " + auth(k3.PublicKey()) + "\n" +
		"@cert-authority *.corp " + auth(k3.PublicKey()) + "\n" +
		"not a valid line\n" +
		"[gamma.example]:2222 " + auth(k1.PublicKey()) + "\n"
	p := filepath.Join(t.TempDir(), "kh")
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	k := NewKnownHosts([]string{p}, nil)
	ctx := context.Background()
	es, err := k.TrustEntries(ctx)
	if err != nil || len(es) != 5 {
		t.Fatalf("TrustEntries = %+v, %v", es, err)
	}
	wantHosts := []string{"alpha.example", "", "beta.example", "*.corp", "[gamma.example]:2222"}
	for i, e := range es {
		if e.Host != wantHosts[i] || e.Type != "ssh-ed25519" || !strings.HasPrefix(e.Fingerprint, "SHA256:") {
			t.Errorf("entry %d = %+v", i, e)
		}
	}
	if !strings.HasPrefix(es[0].ID, "L2:") || !strings.HasPrefix(es[2].ID, "R5:") || !strings.HasPrefix(es[3].ID, "R6:") {
		t.Fatalf("IDs = %q %q %q", es[0].ID, es[2].ID, es[3].ID)
	}
	for _, i := range []int{2, 3} {
		if err := k.RemoveTrust(ctx, es[i].ID); !errors.Is(err, pfs.ErrPermission) {
			t.Errorf("remove read-only %d: err = %v", i, err)
		}
	}
	if err := k.RemoveTrust(ctx, "L99:SHA256:x"); !errors.Is(err, pfs.ErrNotExist) {
		t.Errorf("unknown ID: err = %v", err)
	}
	if err := k.RemoveTrust(ctx, es[1].ID); err != nil { // the hashed entry
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	want := strings.Replace(content, hashed+" "+auth(k2.PublicKey())+"\n", "", 1)
	if string(data) != want {
		t.Fatalf("file after remove:\n%s\nwant:\n%s", data, want)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed to %v", fi.Mode())
	}
	if err := k.RemoveTrust(ctx, es[1].ID); !errors.Is(err, pfs.ErrNotExist) { // the stale ID
		t.Fatalf("second remove: err = %v", err)
	}
	if err := k.RemoveTrust(ctx, es[0].ID); err != nil {
		t.Fatal(err)
	}
	if es, _ = k.TrustEntries(ctx); len(es) != 3 || es[0].Host != "beta.example" {
		t.Fatalf("entries = %+v", es)
	}
	if _, err := k.TrustEntries(canceledCtx()); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
	if err := k.RemoveTrust(canceledCtx(), "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled remove: %v", err)
	}
	empty := NewKnownHosts([]string{filepath.Join(t.TempDir(), "new", "kh")}, nil)
	if es, err := empty.TrustEntries(ctx); err != nil || len(es) != 0 {
		t.Fatalf("new file: %v, %v", es, err)
	}
	if err := empty.RemoveTrust(ctx, "L1:x"); !errors.Is(err, pfs.ErrNotExist) {
		t.Fatalf("remove from empty: %v", err)
	}
}

func TestKnownHostsTrustErrors(t *testing.T) {
	t.Parallel()
	k := NewKnownHosts([]string{filepath.Join(t.TempDir(), "kh")}, nil)
	signer, _ := newKey(t)
	ctx := context.Background()
	for name, req := range map[string]pfs.TrustRequest{
		"bad key": {Raw: []byte("junk"), URL: &url.URL{Host: "h"}},
		"no URL":  {Raw: signer.PublicKey().Marshal()},
		"no host": {Raw: signer.PublicKey().Marshal(), URL: &url.URL{Path: "/x"}},
	} {
		if ok, err := k.Trust(ctx, req); ok || err == nil {
			t.Errorf("%s: Trust = %v, %v", name, ok, err)
		}
	}
	if _, err := k.Trust(canceledCtx(), pfs.TrustRequest{}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

// TestHostKeyHomeDefault changes HOME, so it does not run in parallel.
func TestHostKeyHomeDefault(t *testing.T) {
	srv := newServer(t, nil)
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := baseConfig(srv)
	cfg.Policy = HostKeyDefault
	cfg.Trust = NewKnownHosts(nil, acceptAll) // the default file, ~/.ssh/known_hosts
	dial(t, cfg)
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "known_hosts"))
	if err != nil || !strings.HasPrefix(string(data), "|1|") {
		t.Fatalf("known_hosts = %q, %v", data, err)
	}
	cfg.Trust = NewKnownHosts(nil, nil)
	dial(t, cfg) // strict, and the key is on file
}

func TestKeyProvider(t *testing.T) {
	t.Parallel()
	signer, priv := newKey(t)
	pemFile := writeKey(t, priv, "")
	pemBytes, _ := os.ReadFile(pemFile)
	encFile := writeKey(t, priv, "pw")
	encBytes, _ := os.ReadFile(encFile)
	srv := newServer(t, &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	_, other := newKey(t)

	var realms []string
	creds := pfs.CredentialsFunc(func(_ context.Context, req pfs.CredentialRequest) (pfs.Credentials, error) {
		realms = append(realms, req.Realm)
		return pfs.Credentials{Password: "pw"}, nil
	})
	tests := []struct {
		name string
		keys []pfs.Key
		ok   bool
	}{
		{"signer", []pfs.Key{{Signer: priv}}, true},
		{"pem", []pfs.Key{{PEM: pemBytes}}, true},
		{"encrypted pem", []pfs.Key{{PEM: encBytes}}, true},
		{"unknown key then the right one", []pfs.Key{{Signer: other}, {PEM: pemBytes}}, true},
		{"unknown key only", []pfs.Key{{Signer: other}}, false},
		{"empty key", []pfs.Key{{}}, false},
		{"garbage pem", []pfs.Key{{PEM: []byte("junk")}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseConfig(srv)
			cfg.Password, cfg.Creds, cfg.Keys = "", creds, pfs.StaticKeys(tt.keys...)
			s, err := Dial(context.Background(), cfg)
			if tt.ok != (err == nil) {
				t.Fatalf("Dial: %v", err)
			}
			if err == nil {
				_ = s.Close()
			} else if !errors.Is(err, ErrAuth) {
				t.Fatalf("err = %v, want ErrAuth", err)
			}
		})
	}
	if len(realms) != 1 || realms[0] != "key:"+ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("passphrase realms = %q", realms)
	}
	// A failing provider is named in the error and the password still gets a turn.
	cfg := baseConfig(srv)
	cfg.Keys = pfs.KeysFunc(func(context.Context, *url.URL) ([]pfs.Key, error) { return nil, errors.New("keychain locked") })
	_, err := Dial(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "keychain locked") {
		t.Fatalf("err = %v", err)
	}
}

func TestMatchHost(t *testing.T) {
	t.Parallel()
	h := knownhosts.HashHostname("[h.example]:2222")
	for _, tt := range []struct {
		pattern, addr string
		want          bool
	}{
		{"h.example", "h.example:22", true},
		{"H.Example", "h.example:22", true},
		{"[h.example]:2222", "h.example:2222", true},
		{"h.example", "h.example:2222", false},
		{"*.example", "h.example:22", false},
		{"!h.example", "h.example:22", false},
		{h, "h.example:2222", true},
		{h, "h.example:22", false},
		{"|1|bad", "h.example:22", false},
		{"|1|!!!|!!!", "h.example:22", false},
	} {
		if got := matchHost(tt.pattern, tt.addr); got != tt.want {
			t.Errorf("matchHost(%q, %q) = %v, want %v", tt.pattern, tt.addr, got, tt.want)
		}
	}
}

func TestChangedHashedEntryIsReplaced(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	other, _ := newKey(t)
	p := filepath.Join(t.TempDir(), "kh")
	old := knownhosts.HashHostname(knownhosts.Normalize(srv.Addr())) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.PublicKey()))) + "\n"
	if err := os.WriteFile(p, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	dial(t, trustCfg(srv, []string{p}, acceptAll))
	data, _ := os.ReadFile(p)
	if strings.Count(string(data), "\n") != 1 || string(data) == old {
		t.Fatalf("file = %q", data)
	}
	dial(t, trustCfg(srv, []string{p}, nil))
}
