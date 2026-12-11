package ftp

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// stripFEATAuth removes AUTH TLS from the FEAT reply, as an on-path
// attacker would.
func stripFEATAuth(cmd, _ string) *ftptest.Fault {
	if cmd == "FEAT" {
		return &ftptest.Fault{Reply: "211-Features:\n UTF8\n SIZE\n MDTM\n EPSV\n211 End"}
	}
	return nil
}

// TestPasswordNeedsTLS: a password never leaves the client over plain text
// unless the user chose tls=none, whatever the server or an attacker does
// to the TLS upgrade.
func TestPasswordNeedsTLS(t *testing.T) {
	t.Parallel()
	users := map[string]string{"alice": "secret"}
	tests := []struct {
		name string
		opts ftptest.Options
		q    string
	}{
		{name: "server without TLS", opts: ftptest.Options{Users: users}},
		{name: "AUTH answered with 534", opts: ftptest.Options{TLS: ftptest.TLSExplicit, Users: users,
			Fault: func(cmd, _ string) *ftptest.Fault {
				if cmd == "AUTH" {
					return &ftptest.Fault{Reply: "534 Policy requires no TLS"}
				}
				return nil
			}}},
		{name: "AUTH stripped from FEAT", opts: ftptest.Options{TLS: ftptest.TLSExplicit, Users: users, Fault: stripFEATAuth}},
		{name: "requiretls with tls=none", opts: ftptest.Options{Users: users}, q: "tls=none&requiretls"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &tc.opts)
			var asked atomic.Int32
			prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
				asked.Add(1)
				return fs.Credentials{Password: "secret"}, nil
			})
			_, err := Dial(context.Background(), userURL(srv, "alice", "", tc.q), fs.WithCredentials(prov))
			if !errors.Is(err, ErrPlainLogin) {
				t.Fatalf("Dial error = %v, want ErrPlainLogin", err)
			}
			if tc.q == "" && !strings.Contains(err.Error(), "tls=none") {
				t.Errorf("error %q does not name the opt-in", err)
			}
			if n := srv.Count("USER") + srv.Count("PASS"); n != 0 {
				t.Errorf("server received %d USER/PASS commands, want 0", n)
			}
			if n := asked.Load(); n != 0 {
				t.Errorf("credentials provider asked %d times, want 0", n)
			}
		})
	}
}

// TestAnonymousRequireTLS: requiretls forbids the anonymous plain-text
// fallback.
func TestAnonymousRequireTLS(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{TLS: ftptest.TLSExplicit})
	// The certificate is not trusted, so TLS fails; without requiretls the
	// login would go on in plain text.
	_, err := Dial(context.Background(), urlFor(srv, "ftp", "/", "requiretls"))
	if err == nil {
		t.Fatal("Dial succeeded over plain text under requiretls")
	}
	if n := srv.Count("USER"); n != 0 {
		t.Errorf("server received %d USER commands, want 0", n)
	}
}

// refuseNthAUTH refuses AUTH from the n-th on, like a server whose TLS is
// switched off, or an attacker who answers it.
func refuseNthAUTH(n int32) (func(cmd, arg string) *ftptest.Fault, *atomic.Int32) {
	var seen atomic.Int32
	return func(cmd, _ string) *ftptest.Fault {
		if cmd == "AUTH" && seen.Add(1) >= n {
			return &ftptest.Fault{Reply: "500 AUTH not understood"}
		}
		return nil
	}, &seen
}

// holdStream opens a file and reads from it, so that its connection is busy
// and the next operation needs a second one.
func holdStream(t *testing.T, f *FS) {
	t.Helper()
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.(*File).ReadAt(make([]byte, 10), 0); err != nil {
		t.Fatal(err)
	}
}

// TestTLSSticky: once TLS has worked, a later connection whose AUTH is
// refused fails and does not log in over plain text.
func TestTLSSticky(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		user bool
		pass int // PASS commands the server may have received
	}{
		{name: "password", user: true, pass: 1},
		{name: "anonymous", pass: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fault, auth := refuseNthAUTH(2)
			o := &ftptest.Options{TLS: ftptest.TLSExplicit, Fault: fault}
			if tc.user {
				o.Users = map[string]string{"alice": "secret"}
			}
			srv := start(t, testTree(), o)
			u := urlFor(srv, "ftp", "/", "maxconns=2")
			if tc.user {
				u = userURL(srv, "alice", "secret", "maxconns=2")
			}
			f := dialURL(t, u, fs.WithRootCAs(srv.RootCAs))
			// A protected transfer proves TLS for anonymous logins.
			if _, err := f.ReadFile("hello.txt"); err != nil {
				t.Fatal(err)
			}
			holdStream(t, f)
			_, err := f.ReadDir("music")
			if err == nil {
				t.Fatal("ReadDir succeeded on a connection without TLS")
			}
			if tc.user && (!errors.Is(err, ErrNoTLS) || errors.Is(err, ErrPlainLogin)) {
				// TLS was proven by the password login, so the second
				// connection demanded it and AUTH was refused.
				t.Errorf("ReadDir error = %v, want ErrNoTLS and not ErrPlainLogin", err)
			}
			if auth.Load() < 2 {
				t.Fatalf("AUTH seen %d times, the second connection was never made", auth.Load())
			}
			if got := srv.Count("PASS"); got != tc.pass {
				t.Errorf("server received %d PASS commands, want %d", got, tc.pass)
			}
		})
	}
}

// TestNoFallBackAfterProtectedTransfer: an anonymous login that has moved
// data over TLS does not drop to plain text when a later data connection
// fails, while one whose TLS data never worked does.
func TestNoFallBackAfterProtectedTransfer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		okFirst int32 // protected data connections that work before the failures
		wantErr bool
	}{
		{name: "TLS data worked before", okFirst: 1, wantErr: true},
		{name: "TLS data never worked", okFirst: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var n atomic.Int32
				o := &ftptest.Options{TLS: ftptest.TLSExplicit, BlockData: func() bool { return n.Add(1) > tc.okFirst }}
				srv, dial := memStart(t, testTree(), o)
				var log bytes.Buffer
				var mu sync.Mutex
				h := slog.NewTextHandler(&lockedWriter{w: &log, mu: &mu}, nil)
				f := dialURL(t, urlFor(srv, "ftp", "/", ""), dial, WithTimeouts(0, 0, 0, 2*time.Second),
					fs.WithRootCAs(srv.RootCAs), fs.WithLogger(slog.New(h)))
				if tc.okFirst > 0 {
					if _, err := f.ReadFile("hello.txt"); err != nil {
						t.Fatal(err)
					}
				}
				_, err := f.ReadFile("medium.bin")
				if (err != nil) != tc.wantErr {
					t.Errorf("ReadFile error = %v, want error %v", err, tc.wantErr)
				}
				mu.Lock()
				defer mu.Unlock()
				if fell := strings.Contains(log.String(), "plain text"); fell == tc.wantErr {
					t.Errorf("fell back to plain text = %v, want %v\n%s", fell, !tc.wantErr, log.String())
				}
			})
		})
	}
}
