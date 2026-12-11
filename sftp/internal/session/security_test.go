package session

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
)

const testWait = 30 * time.Second

// within fails the test when f does not return in time, and returns what
// it took.
func within(t *testing.T, what string, f func()) time.Duration {
	t.Helper()
	start := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(testWait):
		t.Fatalf("%s did not return within %v", what, testWait)
	}
	return time.Since(start)
}

func TestDialHangingServer(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		hang sftptest.Hang
	}{
		{"channel never answered", sftptest.HangChannel},
		{"subsystem never answered", sftptest.HangSubsystem},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, nil)
			synctest.Test(t, func(t *testing.T) {
				srv.SetHang(tt.hang)
				cfg := baseConfig(srv)
				cfg.Dialer = pipeDialer(srv)
				cfg.DialTimeout = 200 * time.Millisecond
				start := time.Now()
				_, err := Dial(context.Background(), cfg)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("err = %v, want context.DeadlineExceeded", err)
				}
				if took := time.Since(start); took != cfg.DialTimeout {
					t.Fatalf("Dial took %v of fake time, want the %v dial timeout", took, cfg.DialTimeout)
				}
				if srv.Hung() == 0 {
					t.Fatal("the server never saw the request that it hangs on")
				}
			})
		})
	}
}

func TestDialHangingServerCallerContext(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	synctest.Test(t, func(t *testing.T) {
		srv.SetHang(sftptest.HangSubsystem)
		cfg := baseConfig(srv)
		cfg.Dialer = pipeDialer(srv)
		ctx, cancel := context.WithCancel(context.Background())
		errc := make(chan error, 1)
		go func() { _, err := Dial(ctx, cfg); errc <- err }()
		synctest.Wait() // the Dial is blocked on the request that the server hangs on
		if srv.Hung() == 0 {
			t.Fatal("the server never saw the request that it hangs on")
		}
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

// dropAndHang makes the server drop the open connection and stop answering
// after the login, and waits until the session notices.
func dropAndHang(t *testing.T, s *Session, srv *sftptest.Server, hang sftptest.Hang) {
	t.Helper()
	srv.SetHang(hang)
	srv.DropConnections()
	synctest.Wait()
	if s.Current() != nil {
		t.Fatal("the session never noticed the dropped connection")
	}
}

func TestRedialHangingServer(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	synctest.Test(t, func(t *testing.T) {
		cfg := baseConfig(srv)
		cfg.Dialer = pipeDialer(srv)
		cfg.RetryTimeout = time.Minute
		s := dial(t, cfg)

		dropAndHang(t, s, srv, sftptest.HangSubsystem)

		// The caller's context ends the redial.
		{
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			if _, err := s.Conn(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want context.DeadlineExceeded", err)
			}
		}

		// The next caller is not locked out.
		{
			// The first redial gave up the semaphore with its context.
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			if _, err := s.Conn(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want context.DeadlineExceeded", err)
			}
		}

		// Close aborts a redial.
		{
			before := srv.Hung()
			var err error
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				_, err = s.Conn(context.Background())
			}()
			synctest.Wait() // the redial is blocked on the hung subsystem request
			if srv.Hung() == before {
				t.Fatal("the redial never reached the hung request")
			}
			_ = s.Close()
			<-finished
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("err = %v, want ErrClosed", err)
			}
		}
	})
}

func TestKeyboardInteractiveAnswers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		q     []string
		echos []bool
		want  []string
	}{
		{"one hidden prompt", []string{"Password: "}, []bool{false}, []string{"secret"}},
		{"hidden prompt after a visible one", []string{"User: ", "Password: "}, []bool{true, false}, []string{"", "secret"}},
		{"two hidden prompts get nothing", []string{"Password: ", "Code: "}, []bool{false, false}, []string{"", ""}},
		{"only visible prompts", []string{"Name: "}, []bool{true}, []string{""}},
		{"no prompts", nil, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := &auth{cfg: &Config{Password: "secret"}, ctx: context.Background()}
			got, err := a.interactive("", "", tt.q, tt.echos)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(got, "|") != strings.Join(tt.want, "|") || len(got) != len(tt.want) {
				t.Fatalf("answers = %q, want %q", got, tt.want)
			}
		})
	}
}

// swapServer is a dialer that connects, over an in-memory pipe, to whichever
// server is current. It is for tests inside a synctest bubble.
type swapServer struct {
	srv atomic.Pointer[sftptest.Server]
}

func (d *swapServer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return pipeDialer(d.srv.Load())(ctx, network, addr)
}

func TestReconnectPinsHostKey(t *testing.T) {
	t.Parallel()
	srv1 := newServer(t, nil)
	srv2 := newServer(t, nil) // another host key
	synctest.Test(t, func(t *testing.T) {
		d := &swapServer{}
		d.srv.Store(srv1)

		var asked atomic.Int32
		ask := fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
			asked.Add(1)
			return true, nil
		})
		cfg := trustCfg(srv1, []string{filepath.Join(t.TempDir(), "kh")}, ask)
		cfg.Dialer = d.dial
		cfg.RetryTimeout = time.Minute
		s := dial(t, cfg)
		if asked.Load() != 1 {
			t.Fatalf("asked %d times on the first connection", asked.Load())
		}
		c1, err := s.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}

		// Same key again: no prompt, a new generation.
		srv1.DropConnections()
		<-c1.Client.Done()
		c2, err := s.Conn(context.Background())
		if err != nil || c2.Gen != 2 {
			t.Fatalf("Conn = %v, %v", c2, err)
		}
		if asked.Load() != 1 {
			t.Fatalf("asked %d times, want the pinned key accepted silently", asked.Load())
		}

		// Another key: refused as a changed key, without asking.
		d.srv.Store(srv2)
		srv1.DropConnections()
		<-c2.Client.Done()
		start := time.Now()
		_, err = s.Conn(context.Background())
		var he *HostKeyError
		if !errors.As(err, &he) || !errors.Is(err, ErrHostKey) || !he.Changed {
			t.Fatalf("err = %v, want a changed *HostKeyError", err)
		}
		if he.Fingerprint != ssh.FingerprintSHA256(srv2.HostKey()) || len(he.Known) != 1 || he.Known[0] != ssh.FingerprintSHA256(srv1.HostKey()) {
			t.Fatalf("HostKeyError = %+v", he)
		}
		if asked.Load() != 1 {
			t.Fatalf("the provider was asked about the new key (%d calls)", asked.Load())
		}
		if time.Since(start) != 0 {
			t.Fatalf("retried a permanent error for %v of fake time", time.Since(start))
		}
	})
}

func TestReconnectPinsInsecureAndCallbackPolicies(t *testing.T) {
	t.Parallel()
	srv1 := newServer(t, nil)
	srv2 := newServer(t, nil)
	synctest.Test(t, func(t *testing.T) {
		d := &swapServer{}
		d.srv.Store(srv1)
		cfg := baseConfig(srv1) // HostKeyInsecure
		cfg.Dialer = d.dial
		cfg.RetryTimeout = time.Minute
		s := dial(t, cfg)
		c1, _ := s.Conn(context.Background())
		d.srv.Store(srv2)
		srv1.DropConnections()
		<-c1.Client.Done()
		if _, err := s.Conn(context.Background()); !errors.Is(err, ErrHostKey) {
			t.Fatalf("err = %v, want ErrHostKey", err)
		}
	})
}

func TestPinnedKeyDoesNotOverrideRevoked(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	fp := ssh.FingerprintSHA256(srv.HostKey())
	line := knownhosts.Line([]string{srv.Addr()}, srv.HostKey())
	for _, tt := range []struct {
		name    string
		file    string
		wantErr bool
	}{
		{"pinned and revoked", "@revoked " + line + "\n", true},
		{"pinned, not listed", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "kh")
			if err := os.WriteFile(p, []byte(tt.file), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := trustCfg(srv, []string{p}, nil)
			cfg.Pins = []string{fp}
			s, err := Dial(context.Background(), cfg)
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("Dial: %v", err)
				}
				_ = s.Close()
				return
			}
			var he *HostKeyError
			if !errors.As(err, &he) || !he.Revoked {
				t.Fatalf("err = %v, want a revoked *HostKeyError", err)
			}
		})
	}
}

// useHome points HOME at a temporary directory and returns it with the path
// of an application known_hosts file in another one, whose directory does
// not exist yet. Tests that call it cannot run in parallel.
func useHome(t *testing.T) (home, app string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	return home, filepath.Join(t.TempDir(), "beatglow-fs", AppKnownHostsFile)
}

func TestDefaultKnownHostsRecordsInAppFile(t *testing.T) {
	srv := newServer(t, nil)
	home, app := useHome(t)
	cfg := baseConfig(srv)
	cfg.Policy = HostKeyDefault

	// Looking up a host that no file lists creates nothing.
	cfg.Trust = NewDefaultKnownHosts(app, nil)
	if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrHostKey) {
		t.Fatalf("err = %v, want ErrHostKey", err)
	}
	if _, err := os.Stat(filepath.Dir(app)); !os.IsNotExist(err) {
		t.Fatalf("a declined lookup created %s (%v)", filepath.Dir(app), err)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh")); !os.IsNotExist(err) {
		t.Fatalf("a declined lookup created ~/.ssh (%v)", err)
	}
	entries, err := NewDefaultKnownHosts(app, nil).TrustEntries(context.Background())
	if err != nil || len(entries) != 0 {
		t.Fatalf("TrustEntries = %v, %v", entries, err)
	}
	if _, err := os.Stat(app); !os.IsNotExist(err) {
		t.Fatalf("TrustEntries created %s (%v)", app, err)
	}

	// Accepting records the key in the app file, with strict permissions.
	cfg.Trust = NewDefaultKnownHosts(app, acceptAll)
	dial(t, cfg)
	data, err := os.ReadFile(app)
	if err != nil || !strings.HasPrefix(string(data), "|1|") {
		t.Fatalf("app known_hosts = %q, %v", data, err)
	}
	if fi, err := os.Stat(app); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(app)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v, %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh")); !os.IsNotExist(err) {
		t.Fatalf("~/.ssh was created (%v)", err)
	}
	cfg.Trust = NewDefaultKnownHosts(app, nil)
	dial(t, cfg) // strict now, and the key is on file
}

func TestDefaultKnownHostsReadsOpenSSHFile(t *testing.T) {
	srv := newServer(t, nil)
	home, app := useHome(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	userFile := filepath.Join(sshDir, "known_hosts")
	old, _ := newKey(t)
	oldLine := knownhosts.Line([]string{srv.Addr()}, old.PublicKey()) + "\n"
	if err := os.WriteFile(userFile, []byte(oldLine), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig(srv)
	cfg.Policy = HostKeyDefault

	// The file lists another key: a changed key, reported with its line.
	cfg.Trust = NewDefaultKnownHosts(app, nil)
	_, err := Dial(context.Background(), cfg)
	var he *HostKeyError
	if !errors.As(err, &he) || !he.Changed || !strings.HasPrefix(he.Lines[0], userFile+":1") {
		t.Fatalf("err = %v (%+v)", err, he)
	}

	// The user accepts it: the app file gets the key and ~/.ssh/known_hosts
	// stays as it was.
	var reason string
	cfg.Trust = NewDefaultKnownHosts(app, fs.TrustFunc(func(_ context.Context, r fs.TrustRequest) (bool, error) {
		reason = r.Reason
		return true, nil
	}))
	dial(t, cfg)
	if reason != "host key changed" {
		t.Fatalf("reason = %q", reason)
	}
	if got, _ := os.ReadFile(userFile); string(got) != oldLine {
		t.Fatalf("~/.ssh/known_hosts was modified: %q", got)
	}
	if got, err := os.ReadFile(app); err != nil || !strings.HasPrefix(string(got), "|1|") {
		t.Fatalf("app file = %q, %v", got, err)
	}

	// Both files are read and the new key is accepted without asking, though
	// the old line is still there.
	ask := fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) { t.Error("asked"); return false, nil })
	cfg.Trust = NewDefaultKnownHosts(app, ask)
	dial(t, cfg)

	// The old key is no longer accepted: the app file decides for this host.
	k := NewDefaultKnownHosts(app, nil)
	ok, err := k.Trust(context.Background(), fs.TrustRequest{URL: &url.URL{Scheme: "sftp", Host: srv.Addr()}, Raw: old.PublicKey().Marshal()})
	if ok || !errors.As(err, &he) || !he.Changed {
		t.Fatalf("old key: ok=%v err=%v", ok, err)
	}
}

func TestDefaultKnownHostsMissingFilesAreSkipped(t *testing.T) {
	srv := newServer(t, nil)
	_, app := useHome(t)
	userFile := filepath.Join(os.Getenv("HOME"), ".ssh", "known_hosts") // does not exist
	k := NewDefaultKnownHosts(app, nil)
	if got := k.HostKeyAlgorithms(srv.Addr()); got != nil {
		t.Fatalf("algorithms = %v", got)
	}
	if _, err := os.Stat(userFile); !os.IsNotExist(err) { //nolint:gosec // a path below the test's temporary HOME
		t.Fatalf("%s exists (%v)", userFile, err)
	}
}

func TestKnownHostsPromptDoesNotBlockOtherDials(t *testing.T) {
	t.Parallel()
	srvNew := newServer(t, nil)
	srvKnown := newServer(t, nil)
	p := filepath.Join(t.TempDir(), "kh")
	if err := os.WriteFile(p, []byte(knownhosts.Line([]string{srvKnown.Addr()}, srvKnown.HostKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	asking := make(chan struct{})
	release := make(chan struct{})
	ask := fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
		close(asking)
		<-release
		return true, nil
	})
	var wg sync.WaitGroup
	wg.Go(func() {
		s, err := Dial(context.Background(), trustCfg(srvNew, []string{p}, ask))
		if err != nil {
			t.Errorf("blocked dial: %v", err)
			return
		}
		_ = s.Close()
	})
	<-asking
	// The prompt is open. A dial to a known host, and a listing, must not wait.
	within(t, "dial to a known host", func() {
		s, err := Dial(context.Background(), trustCfg(srvKnown, []string{p}, nil))
		if err != nil {
			t.Errorf("Dial: %v", err)
			return
		}
		_ = s.Close()
	})
	within(t, "TrustEntries", func() {
		if _, err := NewKnownHosts([]string{p}, nil).TrustEntries(context.Background()); err != nil {
			t.Errorf("TrustEntries: %v", err)
		}
	})
	close(release)
	wg.Wait()
	if data, _ := os.ReadFile(p); strings.Count(string(data), "\n") != 2 {
		t.Fatalf("known_hosts = %q, want the old line and the new one", data)
	}
}

func TestKnownHostsOnePromptPerHost(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	p := filepath.Join(t.TempDir(), "kh")
	var asked atomic.Int32
	ask := fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
		asked.Add(1)
		time.Sleep(50 * time.Millisecond)
		return true, nil
	})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			s, err := Dial(context.Background(), trustCfg(srv, []string{p}, ask))
			if err != nil {
				t.Errorf("Dial: %v", err)
				return
			}
			_ = s.Close()
		})
	}
	wg.Wait()
	if asked.Load() != 1 {
		t.Fatalf("asked %d times, want 1", asked.Load())
	}
	if data, _ := os.ReadFile(p); strings.Count(string(data), "\n") != 1 {
		t.Fatalf("known_hosts = %q, want one line", data)
	}
}

// TestStalledTransportDoesNotHangClose stops the server from reading after
// the login, so the SSH transport write blocks. Closing must still return.
func TestStalledTransportDoesNotHangClose(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	cfg := baseConfig(srv)
	var stalled atomic.Bool
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	cfg.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		up, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		a, b := net.Pipe()
		go func() { _, _ = io.Copy(b, up) }()
		go func() {
			buf := make([]byte, 4096)
			for {
				if stalled.Load() {
					// Stop reading: writes into the pipe block.
					<-release
					return
				}
				n, err := b.Read(buf)
				if err != nil {
					return
				}
				if _, err := up.Write(buf[:n]); err != nil {
					return
				}
			}
		}()
		return a, nil
	}
	s := dial(t, cfg)
	c, err := s.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	stalled.Store(true)
	done := make(chan error, 1)
	go func() {
		var err error
		for range 50 {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			_, err = c.Client.Stat(ctx, "/")
			cancel()
			if err != nil {
				break
			}
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Stat succeeded against a stalled transport")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Stat still blocked long after a 200ms context")
	}
	within(t, "Session.Close", func() { _ = s.Close() })
}

func TestReconnectRefusesPinnedKeyMarkedRevoked(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	p := filepath.Join(t.TempDir(), "kh")
	line := knownhosts.Line([]string{srv.Addr()}, srv.HostKey())
	if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := trustCfg(srv, []string{p}, nil)
	cfg.RetryTimeout = time.Minute
	s := dial(t, cfg)
	c1, _ := s.Conn(context.Background())
	if err := os.WriteFile(p, []byte("@revoked "+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.DropConnections()
	<-c1.Client.Done()
	_, err := s.Conn(context.Background())
	var he *HostKeyError
	if !errors.As(err, &he) || !he.Revoked {
		t.Fatalf("err = %v, want a revoked *HostKeyError", err)
	}
}

func TestKnownHostsNeverUpgradesConsent(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	other, _ := newKey(t)
	p := filepath.Join(t.TempDir(), "kh")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	otherLine := knownhosts.Line([]string{srv.Addr()}, other.PublicKey()) + "\n"
	ask := fs.TrustFunc(func(_ context.Context, req fs.TrustRequest) (bool, error) {
		// Another process lists a different key for the host during the prompt.
		if err := os.WriteFile(p, []byte(otherLine), 0o600); err != nil {
			t.Error(err)
		}
		return !req.Changed, nil // accepts a new host, never a changed key
	})
	_, err := Dial(context.Background(), trustCfg(srv, []string{p}, ask))
	var he *HostKeyError
	if !errors.As(err, &he) || !he.Changed {
		t.Fatalf("err = %v, want a changed *HostKeyError", err)
	}
	if data, _ := os.ReadFile(p); string(data) != otherLine {
		t.Fatalf("known_hosts = %q, the listed key was replaced without consent", data)
	}
}

func TestKnownHostsHostNameAliases(t *testing.T) {
	t.Parallel()
	listed, _ := newKey(t)
	offered, _ := newKey(t)
	p := filepath.Join(t.TempDir(), "kh")
	if err := os.WriteFile(p, []byte(knownhosts.Line([]string{"nas.local"}, listed.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"nas.local", "NAS.local", "nas.local.", "Nas.Local", "NAS.LOCAL."} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			k := NewKnownHosts([]string{p}, nil)
			ok, err := k.Trust(context.Background(), fs.TrustRequest{
				URL: &url.URL{Scheme: "sftp", Host: host}, Raw: offered.PublicKey().Marshal(),
			})
			var he *HostKeyError
			if ok || !errors.As(err, &he) || !he.Changed {
				t.Fatalf("ok=%v err=%v, want a changed *HostKeyError", ok, err)
			}
			ok, err = k.Trust(context.Background(), fs.TrustRequest{
				URL: &url.URL{Scheme: "sftp", Host: host}, Raw: listed.PublicKey().Marshal(),
			})
			if !ok || err != nil {
				t.Fatalf("listed key: ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestKnownHostsRecordsNormalizedHost(t *testing.T) {
	t.Parallel()
	key, _ := newKey(t)
	p := filepath.Join(t.TempDir(), "kh")
	k := NewKnownHosts([]string{p}, acceptAll)
	req := func(host string) fs.TrustRequest {
		return fs.TrustRequest{URL: &url.URL{Scheme: "sftp", Host: host}, Raw: key.PublicKey().Marshal()}
	}
	if ok, err := k.Trust(context.Background(), req("NAS.local.")); !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	strict := NewKnownHosts([]string{p}, nil)
	if ok, err := strict.Trust(context.Background(), req("nas.local")); !ok || err != nil {
		t.Fatalf("recorded under an alias, not found by the plain name: ok=%v err=%v", ok, err)
	}
	if data, _ := os.ReadFile(p); strings.Count(string(data), "\n") != 1 {
		t.Fatalf("known_hosts = %q", data)
	}
}

func newECDSAKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// TestAppFileIsAuthoritativeAnySpelling seeds ~/.ssh/known_hosts with an old
// key under an existing spelling, accepts a changed key (which the app file
// records in the normalised spelling), and checks that the old key is then
// refused and only the new key's algorithm is offered.
func TestAppFileIsAuthoritativeAnySpelling(t *testing.T) {
	for _, tt := range []struct {
		name  string
		entry func(ssh.PublicKey) string
		url   string
		addr  string
	}{
		{"plain mixed case", func(k ssh.PublicKey) string { return knownhosts.Line([]string{"NAS.local"}, k) + "\n" }, "sftp://u@NAS.local", "NAS.local:22"},
		{"hashed mixed case", func(k ssh.PublicKey) string { return legacyKeyLine("NAS.local:22", k) + "\n" }, "sftp://u@NAS.local", "NAS.local:22"},
		{"plain trailing dot", func(k ssh.PublicKey) string { return knownhosts.Line([]string{"nas.local."}, k) + "\n" }, "sftp://u@nas.local.", "nas.local.:22"},
		{"plain mixed case with port", func(k ssh.PublicKey) string { return knownhosts.Line([]string{"[NAS.local]:2222"}, k) + "\n" }, "sftp://u@NAS.local:2222", "NAS.local:2222"},
		{"upper case IPv6", func(k ssh.PublicKey) string { return knownhosts.Line([]string{"FE80::1"}, k) + "\n" }, "sftp://u@[FE80::1]", "[FE80::1]:22"},
		{"already normalised", func(k ssh.PublicKey) string { return knownhosts.Line([]string{"nas.local"}, k) + "\n" }, "sftp://u@nas.local", "nas.local:22"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			home, app := useHome(t)
			old := newECDSAKey(t)
			fresh, _ := newKey(t)
			if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
				t.Fatal(err)
			}
			sshFile := filepath.Join(home, ".ssh", "known_hosts")
			if err := os.WriteFile(sshFile, []byte(tt.entry(old)), 0o600); err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			var sawChanged bool
			accept := NewDefaultKnownHosts(app, fs.TrustFunc(func(_ context.Context, r fs.TrustRequest) (bool, error) {
				sawChanged = r.Changed
				return true, nil
			}))
			if ok, err := accept.Trust(context.Background(), fs.TrustRequest{URL: u, Raw: fresh.PublicKey().Marshal()}); !ok || err != nil {
				t.Fatalf("accepting the changed key: ok=%v err=%v", ok, err)
			}
			if !sawChanged {
				t.Fatal("the prompt was not told the key changed")
			}
			if _, err := os.Stat(app); err != nil {
				t.Fatal(err)
			}
			strict := NewDefaultKnownHosts(app, nil)
			ok, err := strict.Trust(context.Background(), fs.TrustRequest{URL: u, Raw: old.Marshal()})
			var he *HostKeyError
			if ok || !errors.As(err, &he) || !he.Changed {
				t.Fatalf("old key: ok=%v err=%v, want a changed *HostKeyError", ok, err)
			}
			if ok, err := strict.Trust(context.Background(), fs.TrustRequest{URL: u, Raw: fresh.PublicKey().Marshal()}); !ok || err != nil {
				t.Fatalf("new key: ok=%v err=%v", ok, err)
			}
			algs := strict.HostKeyAlgorithms(tt.addr)
			if len(algs) != 1 || algs[0] != ssh.KeyAlgoED25519 {
				t.Fatalf("algorithms = %v, want only %s", algs, ssh.KeyAlgoED25519)
			}
		})
	}
}

// TestAppFileIsAuthoritativeReverse has the app file list the new key under
// the spelling an earlier version wrote, and ~/.ssh list the old key in the
// normalised spelling.
func TestAppFileIsAuthoritativeReverse(t *testing.T) {
	home, app := useHome(t)
	old := newECDSAKey(t)
	fresh, _ := newKey(t)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(knownhosts.Line([]string{"nas.local"}, old)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(app), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(app, []byte(legacyKeyLine("NAS.local:22", fresh.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	u := &url.URL{Scheme: "sftp", Host: "NAS.local"}
	strict := NewDefaultKnownHosts(app, nil)
	ok, err := strict.Trust(context.Background(), fs.TrustRequest{URL: u, Raw: old.Marshal()})
	var he *HostKeyError
	if ok || !errors.As(err, &he) || !he.Changed {
		t.Fatalf("old key: ok=%v err=%v, want a changed *HostKeyError", ok, err)
	}
	if ok, err := strict.Trust(context.Background(), fs.TrustRequest{URL: u, Raw: fresh.PublicKey().Marshal()}); !ok || err != nil {
		t.Fatalf("new key: ok=%v err=%v", ok, err)
	}
	if algs := strict.HostKeyAlgorithms("NAS.local:22"); len(algs) != 1 || algs[0] != ssh.KeyAlgoED25519 {
		t.Fatalf("algorithms = %v", algs)
	}
}

// TestRevokedInOpenSSHFileBeatsAppFile checks that @revoked is honoured from
// ~/.ssh/known_hosts although the app file lists the key.
func TestRevokedInOpenSSHFileBeatsAppFile(t *testing.T) {
	home, app := useHome(t)
	key, _ := newKey(t)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte("@revoked "+knownhosts.Line([]string{"NAS.local"}, key.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(app), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(app, []byte(keyLine("nas.local:22", key.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	u := &url.URL{Scheme: "sftp", Host: "nas.local"}
	ok, err := NewDefaultKnownHosts(app, nil).Trust(context.Background(), fs.TrustRequest{URL: u, Raw: key.PublicKey().Marshal()})
	var he *HostKeyError
	if ok || !errors.As(err, &he) || !he.Revoked {
		t.Fatalf("ok=%v err=%v, want a revoked *HostKeyError", ok, err)
	}
}

// legacyKeyLine writes a hashed line the way an earlier version did, with the
// host in the case the caller gave.
func legacyKeyLine(addr string, key ssh.PublicKey) string {
	return knownhosts.HashHostname(knownhosts.Normalize(addr)) + " " + strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
}

// TestKnownHostsExistingEntriesAnySpelling covers entries written by earlier
// versions or by hand. A plain name matches as written or in lowercase and
// ignores one trailing dot; a hashed entry matches the spelling it was hashed
// from or its lowercase form.
func TestKnownHostsExistingEntriesAnySpelling(t *testing.T) {
	t.Parallel()
	good, _ := newKey(t)
	evil, _ := newKey(t)
	for _, tt := range []struct {
		name  string
		entry func(key ssh.PublicKey, prefix string) string
		urls  []string
	}{
		{"old hashed mixed case", func(k ssh.PublicKey, m string) string { return m + legacyKeyLine("NAS.local:22", k) }, []string{"sftp://u@NAS.local"}},
		{"plaintext mixed case", func(k ssh.PublicKey, m string) string { return m + knownhosts.Line([]string{"NAS.local"}, k) }, []string{"sftp://u@NAS.local"}},
		{"plaintext mixed case with port", func(k ssh.PublicKey, m string) string { return m + knownhosts.Line([]string{"[NAS.local]:2222"}, k) }, []string{"sftp://u@NAS.local:2222"}},
		{"plaintext trailing dot", func(k ssh.PublicKey, m string) string { return m + knownhosts.Line([]string{"nas.local."}, k) }, []string{"sftp://u@nas.local.", "sftp://u@nas.local", "sftp://u@NAS.local"}},
		{"upper case IPv6", func(k ssh.PublicKey, m string) string { return m + knownhosts.Line([]string{"FE80::1"}, k) }, []string{"sftp://u@[FE80::1]"}},
		{"old hashed IPv6 with port", func(k ssh.PublicKey, m string) string { return m + legacyKeyLine("[FE80::1]:2222", k) }, []string{"sftp://u@[FE80::1]:2222"}},
		{"lower case entry", func(k ssh.PublicKey, m string) string { return m + knownhosts.Line([]string{"nas.local"}, k) }, []string{"sftp://u@NAS.LOCAL.", "sftp://u@nas.local"}},
	} {
		for _, raw := range tt.urls {
			t.Run(tt.name+" "+raw, func(t *testing.T) {
				t.Parallel()
				u, err := url.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				write := func(name, content string) string {
					p := filepath.Join(t.TempDir(), name)
					if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return p
				}
				var sawUnchanged atomic.Bool
				ask := fs.TrustFunc(func(_ context.Context, r fs.TrustRequest) (bool, error) {
					if !r.Changed {
						sawUnchanged.Store(true)
					}
					return !r.Changed, nil
				})
				p := write("kh", tt.entry(good.PublicKey(), ""))
				k := NewKnownHosts([]string{p}, ask)
				ok, err := k.Trust(context.Background(), fs.TrustRequest{URL: u, Raw: evil.PublicKey().Marshal()})
				var he *HostKeyError
				if ok || !errors.As(err, &he) || !he.Changed {
					t.Fatalf("foreign key: ok=%v err=%v, want a changed *HostKeyError", ok, err)
				}
				if sawUnchanged.Load() {
					t.Fatal("the prompt was shown a changed key as a new host")
				}
				silent := NewKnownHosts([]string{p}, fs.TrustFunc(func(context.Context, fs.TrustRequest) (bool, error) {
					t.Error("asked about a listed key")
					return false, nil
				}))
				if ok, err := silent.Trust(context.Background(), fs.TrustRequest{URL: u, Raw: good.PublicKey().Marshal()}); !ok || err != nil {
					t.Fatalf("listed key: ok=%v err=%v", ok, err)
				}
				rp := write("kh-revoked", tt.entry(good.PublicKey(), "@revoked "))
				ok, err = NewKnownHosts([]string{rp}, ask).Trust(context.Background(), fs.TrustRequest{URL: u, Raw: good.PublicKey().Marshal()})
				if ok || !errors.As(err, &he) || !he.Revoked {
					t.Fatalf("revoked: ok=%v err=%v, want a revoked *HostKeyError", ok, err)
				}
			})
		}
	}
}

func TestKnownHostsReplaceRemovesEverySpelling(t *testing.T) {
	t.Parallel()
	old1, _ := newKey(t)
	old2, _ := newKey(t)
	fresh, _ := newKey(t)
	p := filepath.Join(t.TempDir(), "kh")
	content := legacyKeyLine("NAS.local:22", old1.PublicKey()) + "\n" + knownhosts.Line([]string{"nas.local."}, old2.PublicKey()) + "\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	k := NewKnownHosts([]string{p}, acceptAll)
	u := &url.URL{Scheme: "sftp", Host: "NAS.local"}
	if ok, err := k.Trust(context.Background(), fs.TrustRequest{URL: u, Raw: fresh.PublicKey().Marshal()}); !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	data, _ := os.ReadFile(p)
	if strings.Count(string(data), "\n") != 1 {
		t.Fatalf("known_hosts = %q, want only the new line", data)
	}
	if ok, err := NewKnownHosts([]string{p}, nil).Trust(context.Background(), fs.TrustRequest{URL: u, Raw: old1.PublicKey().Marshal()}); ok || err == nil {
		t.Fatalf("the replaced key is still accepted: ok=%v err=%v", ok, err)
	}
}

func TestNormHostIsASCIIOnly(t *testing.T) {
	t.Parallel()
	if got := normHost("Kitchen.Local."); got != "Kitchen.local" {
		t.Fatalf("normHost = %q, the Kelvin sign must stay as it is", got)
	}
	if got := normHost("NAS.Local."); got != "nas.local" {
		t.Fatalf("normHost = %q", got)
	}
}
