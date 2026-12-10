package smb

import (
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"net"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// TestEmptyPasswordIsUnsigned checks that a login with an empty password
// needs AllowUnsigned even though the server signs the session with the
// key it derives: the key comes from values that are on the wire, so an
// on-path attacker can compute it too.
func TestEmptyPasswordIsUnsigned(t *testing.T) {
	t.Parallel()
	emptyCreds := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Username: "bob"}, nil
	})
	tests := []struct {
		name    string
		url     string
		creds   fs.CredentialsProvider
		wantErr error
	}{
		{name: "URL, refused by default", url: "smb://bob:@localhost:%s/share", wantErr: ErrUnsigned},
		{name: "provider, refused by default", url: "smb://localhost:%s/share", creds: emptyCreds, wantErr: ErrUnsigned},
		{name: "URL, allowed", url: "smb://bob:@localhost:%s/share?unsigned=true"},
		{name: "provider, allowed", url: "smb://localhost:%s/share?unsigned=true", creds: emptyCreds},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, err := smbtest.NewServer(smbtest.Options{
				Shares:  map[string]gofs.FS{"share": testTree()},
				Users:   map[string]string{"bob": ""},
				Credits: 64,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })
			_, port, _ := net.SplitHostPort(srv.Addr())
			var opts []fs.OpenOption
			if tt.creds != nil {
				opts = append(opts, fs.WithCredentials(tt.creds))
			}
			f, err := Dial(t.Context(), fmt.Sprintf(tt.url, port), opts...)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Dial error %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if f.c.signed.Load() {
				t.Error("an empty-password login counted as signed")
			}
			if !f.c.cur.weak {
				t.Error("the link of an empty-password login is not weak")
			}
		})
	}
}

// TestEmptyPasswordReconnectNotSigned checks that an FS opened with an
// empty password is treated as unsigned on a reconnect: a changed server
// gets an anonymous login instead of errChangedSigned.
func TestEmptyPasswordReconnectNotSigned(t *testing.T) {
	t.Parallel()
	start := func(o smbtest.Options) *smbtest.Server {
		o.Shares = map[string]gofs.FS{"share": testTree()}
		o.Users = map[string]string{"bob": ""}
		o.ShareUsers = map[string][]string{}
		o.Credits = 64
		srv, err := smbtest.NewServer(o)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}
	a, b := start(smbtest.Options{}), start(smbtest.Options{ServerGUID: [16]byte{0xEE, 1, 2, 3}})
	var dials atomic.Int32
	dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		addr := b.Addr()
		if dials.Add(1) == 1 {
			addr = a.Addr()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	f, err := Dial(t.Context(), "smb://bob:@nas/share?unsigned=true", WithDialer(dialer))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	first := f.c.cur
	a.DropConnections()
	<-first.conn.Done()
	if _, err := f.Stat("hello.txt"); errors.Is(err, ErrServerChanged) {
		t.Fatalf("Stat after the drop: %v, want an anonymous login to the changed server", err)
	}
}
