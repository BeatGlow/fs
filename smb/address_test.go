package smb

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// dialLog records the addresses a Dialer was asked for.
type dialLog struct {
	mu    sync.Mutex
	addrs []string
}

func (d *dialLog) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, network, addr)
}

func (d *dialLog) get() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

// TestWithAddress opens smb://nas.invalid:PORT with the loopback address:
// the connection goes there, also after a reconnect, while the name stays
// the identity in the NTLM target name and the tree connect path.
func TestWithAddress(t *testing.T) {
	t.Parallel()
	srv := authServer(t, wantTarget("cifs/nas.invalid"))
	_, port, err := net.SplitHostPort(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	want := net.JoinHostPort("127.0.0.1", port)
	var dl dialLog
	rec := fs.CredentialsFunc(func(_ context.Context, r fs.CredentialRequest) (fs.Credentials, error) {
		if r.Addr != want {
			t.Errorf("CredentialRequest.Addr = %q, want %q", r.Addr, want)
		}
		if h := r.URL.Hostname(); h != "nas.invalid" {
			t.Errorf("CredentialRequest.URL host = %q, want nas.invalid", h)
		}
		return fs.Credentials{Username: "alice", Password: alicePassword}, nil
	})
	f, err := Dial(t.Context(), "smb://nas.invalid:"+port+"/share",
		fs.WithAddress(netip.MustParseAddr("127.0.0.1")), fs.WithCredentials(rec), WithDialer(dl.dial))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.ReadFile("hello.txt"); err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var path string
	for _, r := range srv.Requests() {
		if r.Command == smbtest.CommandTreeConnect {
			path = r.Path
		}
	}
	if path != `\\nas.invalid\share` {
		t.Errorf("tree connect path = %q, want %q", path, `\\nas.invalid\share`)
	}
	if n := srv.DropConnections(); n != 1 {
		t.Fatalf("DropConnections = %d, want 1", n)
	}
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatalf("Stat after the drop: %v", err)
	}
	got := dl.get()
	if len(got) != 2 || got[0] != want || got[1] != want {
		t.Errorf("dialed %q, want %q twice", got, want)
	}
}
