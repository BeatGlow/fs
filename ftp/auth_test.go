package ftp

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

func userURL(srv *ftptest.Server, user, pass, q string) string {
	u := url.URL{Scheme: "ftp", Host: srv.Addr, Path: "/", RawQuery: q}
	switch {
	case pass != "":
		u.User = url.UserPassword(user, pass)
	case user != "":
		u.User = url.User(user)
	}
	return u.String()
}

func TestLogin(t *testing.T) {
	t.Parallel()
	users := &ftptest.Options{Users: map[string]string{"alice": "secret"}}
	tests := []struct {
		name    string
		opts    *ftptest.Options
		url     func(*ftptest.Server) string
		creds   pfs.CredentialsProvider
		wantErr error
	}{
		{name: "anonymous", url: func(s *ftptest.Server) string { return userURL(s, "", "", "") }},
		{name: "password in URL", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "alice", "secret", "tls=none") }},
		{name: "user option", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "", "", "user=alice&tls=none") },
			creds: pfs.StaticCredentials(pfs.Credentials{Password: "secret"})},
		{name: "provider", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "alice", "", "tls=none") },
			creds: pfs.StaticCredentials(pfs.Credentials{Username: "alice", Password: "secret"})},
		{name: "provider declines, URL password", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "alice", "secret", "tls=none") },
			creds: pfs.CredentialsFunc(func(context.Context, pfs.CredentialRequest) (pfs.Credentials, error) {
				return pfs.Credentials{}, pfs.ErrNoCredentials
			})},
		{name: "wrong password", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "alice", "wrong", "tls=none") }, wantErr: ErrAuth},
		{name: "provider gives up", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "alice", "", "tls=none") },
			creds: pfs.StaticCredentials(pfs.Credentials{Password: "wrong"}), wantErr: ErrAuth},
		{name: "anonymous refused", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "", "", "") }, wantErr: ErrAuth},
		{name: "plain password refused with requiretls", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "alice", "secret", "tls=none&requiretls") },
			wantErr: ErrPlainLogin},
		{name: "plain password refused by default", opts: users, url: func(s *ftptest.Server) string { return userURL(s, "alice", "secret", "") },
			wantErr: ErrPlainLogin},
		{name: "anonymous refused with requiretls", url: func(s *ftptest.Server) string { return userURL(s, "", "", "requiretls") },
			wantErr: ErrPlainLogin},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), tc.opts)
			var opts []pfs.OpenOption
			if tc.creds != nil {
				opts = append(opts, pfs.WithCredentials(tc.creds))
			}
			f, err := Dial(context.Background(), tc.url(srv), opts...)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("Dial error = %v, want %v", err, tc.wantErr)
				}
				if err != nil && strings.Contains(err.Error(), "secret") {
					t.Errorf("error %q contains the password", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			_ = f.Close()
		})
	}
}

func TestProviderAskedAgainAfterWrongPassword(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{Users: map[string]string{"alice": "secret"}})
	var (
		mu       sync.Mutex
		attempts []int
	)
	prov := pfs.CredentialsFunc(func(_ context.Context, req pfs.CredentialRequest) (pfs.Credentials, error) {
		mu.Lock()
		defer mu.Unlock()
		attempts = append(attempts, req.Attempt)
		if _, has := req.URL.User.Password(); has || req.URL.User.Username() != "alice" {
			t.Errorf("request URL %v carries a password or lacks the user", req.URL)
		}
		if req.Attempt == 1 {
			return pfs.Credentials{Password: "typo"}, nil
		}
		return pfs.Credentials{Password: "secret"}, nil
	})
	f, err := Dial(context.Background(), userURL(srv, "alice", "", "maxconns=2&tls=none"), pfs.WithCredentials(prov))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = f.Close() }()
	// Two connections at once: the second login uses the cached password.
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.(*File).ReadAt(make([]byte, 10), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadDir("music"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(attempts) != 2 || attempts[0] != 1 || attempts[1] != 2 {
		t.Errorf("provider attempts = %v, want [1 2]", attempts)
	}
}

func TestPlainPasswordWarning(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{Users: map[string]string{"alice": "secret"}})
	var buf bytes.Buffer
	var mu sync.Mutex
	h := slog.NewTextHandler(&lockedWriter{w: &buf, mu: &mu}, &slog.HandlerOptions{Level: slog.LevelDebug})
	f, err := Dial(context.Background(), userURL(srv, "alice", "secret", "tls=none"), pfs.WithLogger(slog.New(h)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadFile("hello.txt"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "plain text") {
		t.Errorf("log lacks the plain-text warning:\n%s", out)
	}
	if strings.Contains(out, "secret") || strings.Contains(out, "alice") {
		t.Errorf("log contains a credential (password or user name):\n%s", out)
	}
	if !strings.Contains(out, "cmd=RETR") || strings.Contains(out, "cmd=PASS") {
		t.Errorf("debug log should list RETR and never PASS:\n%s", out)
	}
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
