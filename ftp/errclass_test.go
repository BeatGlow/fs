package ftp

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

func TestSentinelClasses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		err       error
		is        error
		wantClass fs.Class
		wantText  string
	}{
		{name: "ErrAuth", err: ErrAuth, is: fs.ErrAuth, wantClass: fs.ClassAuth, wantText: "ftp: login refused"},
		{name: "ErrBroken", err: ctrl.ErrBroken, is: ctrl.ErrBroken, wantClass: fs.ClassUnreachable, wantText: "ftp: control connection lost"},
		{name: "530 reply", err: &ctrl.ReplyError{Cmd: "PASS", Code: 530}, is: fs.ErrAuth, wantClass: fs.ClassAuth, wantText: `ftp: PASS: 530 ""`},
		{name: "421 reply", err: &ctrl.ReplyError{Cmd: "NOOP", Code: 421}, is: ctrl.ErrBroken, wantClass: fs.ClassUnreachable, wantText: `ftp: NOOP: 421 ""`},
		{name: "530 Error", err: &Error{Op: "RETR", Code: 530}, is: fs.ErrAuth, wantClass: fs.ClassAuth},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if !errors.Is(tc.err, tc.is) {
				t.Errorf("errors.Is(%v, %v) = false", tc.err, tc.is)
			}
			if got := fs.Classify(tc.err); got != tc.wantClass {
				t.Errorf("Classify = %v, want %v", got, tc.wantClass)
			}
			if tc.wantText != "" && tc.err.Error() != tc.wantText {
				t.Errorf("Error() = %q, want %q", tc.err.Error(), tc.wantText)
			}
		})
	}
}

type credEvent struct {
	attempt  int
	accepted bool
}

// observer is a credentials helper that answers from passwords and records
// the results it is told.
type observer struct {
	passwords []string // answer for attempt n is passwords[n-1]; "" declines
	mu        sync.Mutex
	asked     []int
	events    []credEvent
}

func (o *observer) Credentials(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.asked = append(o.asked, req.Attempt)
	if req.Attempt > len(o.passwords) || o.passwords[req.Attempt-1] == "" {
		return fs.Credentials{}, fs.ErrNoCredentials
	}
	return fs.Credentials{Password: o.passwords[req.Attempt-1]}, nil
}

func (o *observer) CredentialResult(_ context.Context, req fs.CredentialRequest, accepted bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, credEvent{req.Attempt, accepted})
}

func TestCredentialResult(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		passwords  []string
		urlPass    string
		wantEvents []credEvent
		wantErr    bool
	}{
		{
			name:       "wrong then right",
			passwords:  []string{"typo", "secret"},
			wantEvents: []credEvent{{1, false}, {2, true}},
		},
		{
			name:       "right at once",
			passwords:  []string{"secret"},
			wantEvents: []credEvent{{1, true}},
		},
		{
			name:       "refused until the attempts run out",
			passwords:  []string{"a", "b", "c"},
			wantEvents: []credEvent{{1, false}, {2, false}, {3, false}},
			wantErr:    true,
		},
		{
			name:    "declined, URL password works",
			urlPass: "secret",
		},
		{
			name:    "declined, URL password refused",
			urlPass: "wrong",
			wantErr: true,
		},
		{
			name:    "declined, nothing else",
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &ftptest.Options{Users: map[string]string{"alice": "secret"}})
			obs := &observer{passwords: tc.passwords}
			f, err := Dial(context.Background(), userURL(srv, "alice", tc.urlPass, "maxconns=2&tls=none"), fs.WithCredentials(obs))
			if (err != nil) != tc.wantErr {
				t.Fatalf("Dial error = %v, want error: %t", err, tc.wantErr)
			}
			if err == nil {
				// A second connection logs in with the saved password
				// and does not ask or report again.
				file, err := f.Open("big.bin")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.ReadDir("music"); err != nil {
					t.Error(err)
				}
				_ = file.Close()
				_ = f.Close()
			}
			obs.mu.Lock()
			defer obs.mu.Unlock()
			if !slices.Equal(obs.events, tc.wantEvents) {
				t.Errorf("results = %v, want %v", obs.events, tc.wantEvents)
			}
		})
	}
}

func TestCredentialResultNotForStaticOrAnonymous(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts *ftptest.Options
		url  func(*ftptest.Server) string
	}{
		{name: "URL password", opts: &ftptest.Options{Users: map[string]string{"alice": "secret"}},
			url: func(s *ftptest.Server) string { return userURL(s, "alice", "secret", "tls=none") }},
		{name: "anonymous", url: func(s *ftptest.Server) string { return userURL(s, "", "", "") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), tc.opts)
			var events []credEvent
			prov := fs.NewHelper(fs.Helper{
				Result: func(_ context.Context, req fs.CredentialRequest, accepted bool) {
					events = append(events, credEvent{req.Attempt, accepted})
				},
			})
			f, err := Dial(context.Background(), tc.url(srv), fs.WithCredentials(prov))
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			_ = f.Close()
			if len(events) != 0 {
				t.Errorf("results = %v, want none", events)
			}
		})
	}
}

func TestRefusedLoginClass(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{Users: map[string]string{"alice": "secret"}})
	_, err := Dial(context.Background(), userURL(srv, "alice", "wrong", "tls=none"))
	if got := fs.Classify(err); got != fs.ClassAuth {
		t.Errorf("Classify(%v) = %v, want %v", err, got, fs.ClassAuth)
	}
}

func TestUntrustedCertificateClass(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{TLS: ftptest.TLSExplicit})
	_, err := Dial(context.Background(), urlFor(srv, "ftp", "/", "tls=explicit"))
	if !errors.Is(err, ctrl.ErrHandshake) {
		t.Fatalf("Dial error = %v, want a handshake error", err)
	}
	if !errors.Is(err, fs.ErrUntrusted) {
		t.Errorf("errors.Is(%v, fs.ErrUntrusted) = false", err)
	}
	if got := fs.Classify(err); got != fs.ClassTrust {
		t.Errorf("Classify = %v, want %v", got, fs.ClassTrust)
	}
}
