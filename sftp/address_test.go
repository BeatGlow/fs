package sftp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
)

// invalidURL returns a URL whose host does not resolve, on srv's port.
func invalidURL(t testing.TB, srv *sftptest.Server) (rawURL, hostPort string) {
	t.Helper()
	_, port, err := net.SplitHostPort(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	hostPort = net.JoinHostPort("nas.invalid", port)
	u := url.URL{Scheme: "sftp", User: url.UserPassword(sftptest.DefaultUser, sftptest.DefaultPassword), Host: hostPort, Path: "/"}
	return u.String(), hostPort
}

func TestWithAddressDialsTheAddress(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	raw, _ := invalidURL(t, srv)
	loopback := fs.WithAddress(netip.MustParseAddr("127.0.0.1"))

	if _, err := Dial(context.Background(), raw, WithInsecureHostKey(), WithAgent(AgentOff)); err == nil {
		t.Fatal("dialing nas.invalid without an address succeeded")
	}
	f, err := Dial(context.Background(), raw, WithInsecureHostKey(), WithAgent(AgentOff), loopback)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	// A custom dialer gets the chosen address, not the URL host.
	var got string
	dialer := WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		got = addr
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})
	g, err := Dial(context.Background(), raw, WithInsecureHostKey(), WithAgent(AgentOff), loopback, dialer)
	if err != nil {
		t.Fatal(err)
	}
	_ = g.Close()
	if got != srv.Addr() {
		t.Fatalf("dialer got %q, want %q", got, srv.Addr())
	}
}

func TestWithAddressKnownHostsUseURLHost(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	raw, hostPort := invalidURL(t, srv)
	loopback := fs.WithAddress(netip.MustParseAddr("127.0.0.1"))
	kh := filepath.Join(t.TempDir(), "known_hosts")
	var reqs []fs.TrustRequest
	helper := fs.NewHelper(fs.Helper{
		Trust: func(_ context.Context, req fs.TrustRequest) (bool, error) {
			reqs = append(reqs, req)
			return false, nil
		},
	})
	open := func() (*FS, error) {
		return Dial(context.Background(), raw, WithAgent(AgentOff), WithKnownHosts(kh), fs.WithCredentials(helper), loopback)
	}

	// The key is on file under the URL host: accepted without asking.
	if err := os.WriteFile(kh, []byte(knownhosts.Line([]string{knownhosts.Normalize(hostPort)}, srv.HostKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := open()
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if len(reqs) != 0 {
		t.Fatalf("asked about a key that is on file: %+v", reqs)
	}

	// A different key under that name is a changed key for the URL host.
	other, _ := newKey(t)
	if err := os.WriteFile(kh, []byte(knownhosts.Line([]string{knownhosts.Normalize(hostPort)}, other.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = open()
	var he *HostKeyError
	if !errors.As(err, &he) || !he.Changed {
		t.Fatalf("changed key: err = %v", err)
	}
	if len(reqs) != 1 || !reqs[0].Changed || reqs[0].URL == nil || reqs[0].URL.Host != hostPort {
		t.Fatalf("trust requests = %+v, want one changed request for %s", reqs, hostPort)
	}
}
