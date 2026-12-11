package smb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/session"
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
		// Anyone on the network can compute its keys, so it cannot give
		// the confidentiality encrypt=on asks for.
		{name: "URL, encryption required", url: "smb://bob:@localhost:%s/share?unsigned=true&encrypt=on", wantErr: session.ErrEncryptionUnavailable},
		{name: "URL, encryption required, unsigned not allowed", url: "smb://bob:@localhost:%s/share?encrypt=on", wantErr: session.ErrEncryptionUnavailable},
		{name: "provider, encryption required", url: "smb://localhost:%s/share?unsigned=true&encrypt=on", creds: emptyCreds, wantErr: session.ErrEncryptionUnavailable},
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

// TestEmptyPasswordWarns checks that an accepted empty-password login is
// logged as a Warn, since it gives a session that counts as unsigned.
func TestEmptyPasswordWarns(t *testing.T) {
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
	var buf syncBuffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	f, err := Dial(t.Context(), "smb://bob:@localhost:"+port+"/share?unsigned=true", fs.WithLogger(log))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if !strings.Contains(buf.String(), "empty password") {
		t.Errorf("no Warn for the empty-password login; log:\n%s", buf.String())
	}
}

// syncBuffer is a bytes.Buffer safe for the handler's concurrent writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestEmptyPasswordEncryptAsksAgain checks that under encrypt=on a provider
// answer with an empty password is refused without ending the dial: the
// provider is asked again, and a real password then logs in. The refusal
// also names the empty password as its cause.
func TestEmptyPasswordEncryptAsksAgain(t *testing.T) {
	t.Parallel()
	srv, err := smbtest.NewServer(smbtest.Options{
		Shares:  map[string]gofs.FS{"share": testTree()},
		Users:   map[string]string{"bob": "", "alice": "pw"},
		Credits: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	_, port, _ := net.SplitHostPort(srv.Addr())

	var calls atomic.Int32
	creds := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		calls.Add(1)
		if req.Attempt <= 1 {
			return fs.Credentials{Username: "bob"}, nil
		}
		return fs.Credentials{Username: "alice", Password: "pw"}, nil
	})
	f, err := Dial(t.Context(), "smb://localhost:"+port+"/share?encrypt=on", fs.WithCredentials(creds))
	if err != nil {
		t.Fatalf("Dial: %v (provider asked %d times)", err, calls.Load())
	}
	_ = f.Close()
	if got := calls.Load(); got != 2 {
		t.Errorf("provider asked %d times, want 2", got)
	}

	_, err = Dial(t.Context(), "smb://bob:@localhost:"+port+"/share?encrypt=on")
	if !errors.Is(err, session.ErrEncryptionUnavailable) || !strings.Contains(err.Error(), "empty password") {
		t.Errorf("Dial error %v, want ErrEncryptionUnavailable naming the empty password", err)
	}
}

// TestEmptyPasswordGuestWarns checks that user "guest" with an empty
// password logs one Warn whether the server answers with a real guest
// session (warned by the session layer) or with a signed user session
// (warned by the login, since its keys prove nothing).
func TestEmptyPasswordGuestWarns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		users map[string]string
		want  string
	}{
		{name: "guest account is a real user", users: map[string]string{"guest": ""}, want: "smb login with an empty password"},
		{name: "server maps to its guest session", users: map[string]string{"alice": "pw"}, want: "smb session is unsigned"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, err := smbtest.NewServer(smbtest.Options{
				Shares:     map[string]gofs.FS{"share": testTree()},
				Users:      tt.users,
				MapToGuest: true,
				Credits:    64,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })
			_, port, _ := net.SplitHostPort(srv.Addr())
			var buf syncBuffer
			log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			f, err := Dial(t.Context(), "smb://guest:@localhost:"+port+"/share?unsigned=true", fs.WithLogger(log))
			if err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			out := buf.String()
			n := strings.Count(out, "smb login with an empty password") + strings.Count(out, "smb session is unsigned")
			if n != 1 || !strings.Contains(out, tt.want) {
				t.Errorf("got %d unsigned-session Warns, want one saying %q; log:\n%s", n, tt.want, out)
			}
		})
	}
}
