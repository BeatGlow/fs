package smb

import (
	"context"
	"errors"
	gofs "io/fs"
	"net"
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
	f, err := Dial(t.Context(), "smb://localhost:"+port+"/share", WithAllowUnsigned())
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
	f, err := Dial(t.Context(), "smb://nas.example:445/share", WithDialer(dialer), WithAllowUnsigned())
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
// be sent, and a signed FS must not fall back to an anonymous session: the
// client fails with ErrServerChanged before any login.
func TestReconnectServerChanged(t *testing.T) {
	t.Parallel()
	other := [16]byte{0xEE, 1, 2, 3}
	tests := []struct {
		name    string
		host    bool
		second  smbtest.Options
		wantErr error
		noLogin bool // the second server gets no SESSION_SETUP and no TREE_CONNECT
	}{
		{"same server", false, smbtest.Options{}, nil, false},
		{"new GUID, user share", false, smbtest.Options{ServerGUID: other}, ErrServerChanged, true},
		{"new dialect, user share", false, smbtest.Options{Dialects: []uint16{smbtest.Dialect302}}, ErrServerChanged, true},
		// A signed FS is never served anonymously after a reconnect.
		{"new GUID, open share", false, smbtest.Options{ServerGUID: other, ShareUsers: map[string][]string{}}, ErrServerChanged, true},
		{"new GUID, open share, guest server", false, smbtest.Options{ServerGUID: other, ShareUsers: map[string][]string{}, MapToGuest: true}, ErrServerChanged, true},
		{"host mode, new GUID, user share", true, smbtest.Options{ServerGUID: other}, ErrServerChanged, true},
		{"host mode, new GUID, open share", true, smbtest.Options{ServerGUID: other, ShareUsers: map[string][]string{}}, ErrServerChanged, true},
		// The GUID is not authenticated, so the same GUID proves nothing:
		// a relogin that no longer gives a signed session still fails.
		{"same GUID, the user is now a guest", false, smbtest.Options{Users: map[string]string{"bob": "x"}, MapToGuest: true, ShareUsers: map[string][]string{}}, ErrServerChanged, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			start := func(o smbtest.Options) *smbtest.Server {
				o.Shares = map[string]gofs.FS{"share": testTree()}
				if o.Users == nil {
					o.Users = map[string]string{"alice": "pw"}
				}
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
				if tt.noLogin && (r.Command == smbtest.CommandSessionSetup || r.Command == smbtest.CommandTreeConnect) {
					t.Errorf("the second server got command %d; no login may be sent to a server that changed", r.Command)
				}
			}
			if tt.wantErr == nil {
				f.c.mu.Lock()
				weak := f.c.cur.weak
				f.c.mu.Unlock()
				if weak {
					t.Error("the session after the reconnect is unsigned")
				}
			}
		})
	}
}
