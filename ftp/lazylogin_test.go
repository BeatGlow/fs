package ftp

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// events records the order of server commands and provider calls.
type events struct {
	mu  sync.Mutex
	log []string
}

func (e *events) add(s string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.log = append(e.log, s)
}

func (e *events) get() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.log)
}

func (e *events) count(s string) int {
	n := 0
	for _, v := range e.get() {
		if v == s {
			n++
		}
	}
	return n
}

func TestProviderAskedAfterUSER(t *testing.T) {
	t.Parallel()
	var ev events
	srv := start(t, testTree(), &ftptest.Options{
		Users: map[string]string{"alice": "secret"},
		Fault: func(cmd, _ string) *ftptest.Fault {
			if cmd == "USER" || cmd == "PASS" {
				ev.add(cmd)
			}
			return nil
		},
	})
	prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		ev.add("provider")
		return fs.Credentials{Password: "secret"}, nil
	})
	f, err := Dial(context.Background(), userURL(srv, "alice", "", "tls=none"), fs.WithCredentials(prov))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = f.Close()
	got := ev.get()
	if len(got) < 3 || !slices.Equal(got[:3], []string{"USER", "provider", "PASS"}) {
		t.Errorf("events = %v, want USER, provider, PASS first", got)
	}
}

func TestProviderNotAskedWithoutPasswordPrompt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts *ftptest.Options
		user string
	}{
		{name: "server logs in on USER", opts: &ftptest.Options{LoginOnUSER: true, Users: map[string]string{"alice": "x"}}, user: "alice"},
		{name: "anonymous", opts: &ftptest.Options{}, user: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), tc.opts)
			var ev events
			prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
				ev.add("provider")
				return fs.Credentials{Password: "secret"}, nil
			})
			f, err := Dial(context.Background(), userURL(srv, tc.user, "", "tls=none"), fs.WithCredentials(prov))
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			_ = f.Close()
			if n := ev.count("provider"); n != 0 {
				t.Errorf("provider asked %d times, want 0", n)
			}
		})
	}
}

func TestProviderNotAskedAgain(t *testing.T) {
	t.Parallel()
	boom := errors.New("prompt failed")
	tests := []struct {
		name    string
		fault   func(cmd, arg string) *ftptest.Fault
		answer  func() (fs.Credentials, error)
		wantErr error
	}{
		{name: "provider error", answer: func() (fs.Credentials, error) { return fs.Credentials{}, boom }, wantErr: boom},
		{name: "no credentials", answer: func() (fs.Credentials, error) { return fs.Credentials{}, fs.ErrNoCredentials }, wantErr: fs.ErrNoCredentials},
		{
			name: "too many users",
			fault: func(cmd, _ string) *ftptest.Fault {
				if cmd == "PASS" {
					return &ftptest.Fault{Reply: "530 Too many users logged in, try later"}
				}
				return nil
			},
			answer: func() (fs.Credentials, error) { return fs.Credentials{Password: "secret"}, nil },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &ftptest.Options{Users: map[string]string{"alice": "secret"}, Fault: tc.fault})
			var ev events
			prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
				ev.add("provider")
				return tc.answer()
			})
			_, err := Dial(context.Background(), userURL(srv, "alice", "", "tls=none"), fs.WithCredentials(prov))
			if !errors.Is(err, ErrAuth) {
				t.Errorf("Dial error = %v, want ErrAuth", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("Dial error = %v, want %v", err, tc.wantErr)
			}
			if n := ev.count("provider"); n != 1 {
				t.Errorf("provider asked %d times, want 1", n)
			}
		})
	}
}
