package smb

import (
	"context"
	"errors"
	gofs "io/fs"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// TestReconnectPinsAddress checks that, with the default dialer, a redial
// goes to the IP address the first dial reached instead of resolving the
// host name again.
func TestReconnectPinsAddress(t *testing.T) {
	t.Parallel()
	srv, err := smbtest.NewServer(smbtest.Options{Shares: map[string]gofs.FS{"share": testTree()}, Credits: 64})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	_, port, _ := net.SplitHostPort(srv.Addr())
	f, err := Dial(t.Context(), "smb://localhost:"+port+"/share")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if f.c.pinned != srv.Addr() {
		t.Fatalf("pinned %q, want %q", f.c.pinned, srv.Addr())
	}
	// The name no longer resolves, as when a spoofed answer would send it
	// elsewhere: the redial must not look it up.
	f.c.addr = "nas.invalid:" + port
	first := f.c.cur
	srv.DropConnections()
	<-first.conn.Done()
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatalf("Stat after the drop: %v", err)
	}
	if got := connCount(srv); got != 2 {
		t.Errorf("%d connections, want 2", got)
	}
}

// TestReconnectCustomDialerNotPinned checks that a custom dialer gets the
// address as given on every dial: it may be a proxy, whose address says
// nothing about the server.
func TestReconnectCustomDialerNotPinned(t *testing.T) {
	t.Parallel()
	srv, err := smbtest.NewServer(smbtest.Options{Shares: map[string]gofs.FS{"share": testTree()}, Credits: 64})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	var addrs []string
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		addrs = append(addrs, addr)
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Addr())
	}
	f, err := Dial(t.Context(), "smb://nas.example:445/share", WithDialer(dialer))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	first := f.c.cur
	srv.DropConnections()
	<-first.conn.Done()
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 2 || addrs[0] != "nas.example:445" || addrs[1] != "nas.example:445" {
		t.Errorf("dialed %q, want nas.example:445 twice", addrs)
	}
}

// TestReconnectServerChanged reconnects to a second server. When its GUID
// or dialect differ from the first one's, the saved credentials must not
// be sent: the client logs in anonymously or fails with ErrServerChanged.
func TestReconnectServerChanged(t *testing.T) {
	t.Parallel()
	other := [16]byte{0xEE, 1, 2, 3}
	tests := []struct {
		name    string
		host    bool
		second  smbtest.Options
		wantErr error
		anon    bool // the new session is anonymous
	}{
		{"same server", false, smbtest.Options{}, nil, false},
		{"new GUID, user share", false, smbtest.Options{ServerGUID: other}, ErrServerChanged, false},
		{"new dialect, user share", false, smbtest.Options{Dialects: []uint16{smbtest.Dialect302}}, ErrServerChanged, false},
		{"new GUID, open share", false, smbtest.Options{ServerGUID: other, ShareUsers: map[string][]string{}}, nil, true},
		{"host mode, new GUID, user share", true, smbtest.Options{ServerGUID: other}, ErrServerChanged, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			start := func(o smbtest.Options) *smbtest.Server {
				o.Shares = map[string]gofs.FS{"share": testTree()}
				o.Users = map[string]string{"alice": "pw"}
				if o.ShareUsers == nil {
					o.ShareUsers = map[string][]string{"share": {"alice"}}
				}
				o.Credits = 64
				srv, err := smbtest.NewServer(o)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = srv.Close() })
				return srv
			}
			a, b := start(smbtest.Options{}), start(tt.second)
			var dials atomic.Int32
			dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
				addr := b.Addr()
				if dials.Add(1) == 1 {
					addr = a.Addr()
				}
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}
			var asked atomic.Int32
			creds := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
				asked.Add(1)
				return fs.Credentials{Username: "alice", Password: "pw"}, nil
			})
			u := "smb://nas/share"
			name := "hello.txt"
			if tt.host {
				u, name = "smb://nas/", "share/hello.txt"
			}
			f, err := Dial(t.Context(), u, WithDialer(dialer), fs.WithCredentials(creds))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := f.Stat(name); err != nil {
				t.Fatal(err)
			}
			first := f.c.cur
			a.DropConnections()
			<-first.conn.Done()
			_, err = f.Stat(name)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Stat after the change = %v, want %v", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Stat after the change: %v", err)
			}
			if n := asked.Load(); n != 1 {
				t.Errorf("provider asked %d times, want 1", n)
			}
			for _, r := range b.Requests() {
				if r.Command == smbtest.CommandSessionSetup && strings.Contains(strings.ToLower(string(r.Raw)), "a\x00l\x00i\x00c\x00e\x00") {
					if tt.name != "same server" {
						t.Error("the second server got a login as alice")
					}
				}
			}
			if tt.wantErr == nil {
				f.c.mu.Lock()
				anon := f.c.cur.sess.IsAnonymous()
				f.c.mu.Unlock()
				if anon != tt.anon {
					t.Errorf("anonymous session %v, want %v", anon, tt.anon)
				}
			}
		})
	}
}
