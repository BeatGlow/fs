package sftp

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
)

func TestErrorClassSentinels(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		err    error
		target error
	}{
		{"ErrAuth is fs.ErrAuth", ErrAuth, fs.ErrAuth},
		{"ErrHostKey is fs.ErrUntrusted", ErrHostKey, fs.ErrUntrusted},
		{"HostKeyError is fs.ErrUntrusted", &HostKeyError{Host: "h:22"}, fs.ErrUntrusted},
		{"HostKeyError is ErrHostKey", &HostKeyError{Host: "h:22", Changed: true}, ErrHostKey},
		{"wrapped ErrAuth is fs.ErrAuth", fmt.Errorf("%w: the password was rejected", ErrAuth), fs.ErrAuth},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !errors.Is(tt.err, tt.target) {
				t.Errorf("errors.Is(%v, %v) = false, want true", tt.err, tt.target)
			}
		})
	}
	texts := map[string]error{
		"sftp: authentication failed": ErrAuth,
		"sftp: host key rejected":     ErrHostKey,
	}
	for want, err := range texts {
		if got := err.Error(); got != want {
			t.Errorf("Error() = %q, want %q", got, want)
		}
	}
}

func TestClassifyRealFailures(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	wrong := url.URL{Scheme: "sftp", User: url.UserPassword(sftptest.DefaultUser, "wrong"), Host: srv.Addr(), Path: "/"}
	tests := []struct {
		name string
		url  string
		opts []fs.OpenOption
		want fs.Class
	}{
		{"wrong password", wrong.String(), []fs.OpenOption{WithInsecureHostKey()}, fs.ClassAuth},
		{"unknown host key", urlFor(srv, "/"), []fs.OpenOption{WithHostKeyPolicy(HostKeyStrict), WithKnownHosts(filepath.Join(t.TempDir(), "known_hosts"))}, fs.ClassTrust},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Dial(context.Background(), tt.url, tt.opts...)
			if err == nil {
				t.Fatal("Dial succeeded")
			}
			if got := fs.Classify(err); got != tt.want {
				t.Errorf("Classify(%v) = %v, want %v", err, got, tt.want)
			}
		})
	}
}

// result is one CredentialResult call, or one answer when answer is true.
type result struct {
	answer   bool
	realm    string
	attempt  int
	accepted bool
}

// recorder is a credentials provider that logs its answers and the results
// it is told, in order.
type recorder struct {
	mu        sync.Mutex
	passwords []string // answers by call; the last one repeats
	events    []result
}

func (r *recorder) Credentials(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, result{answer: true, realm: req.Realm, attempt: req.Attempt})
	n := 0
	for _, e := range r.events {
		if e.answer && e.realm == req.Realm {
			n++
		}
	}
	return fs.Credentials{Password: r.passwords[min(n, len(r.passwords))-1]}, nil
}

func (r *recorder) CredentialResult(_ context.Context, req fs.CredentialRequest, accepted bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, result{realm: req.Realm, attempt: req.Attempt, accepted: accepted})
}

func TestCredentialResultPassword(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		passwords []string
		wantOK    bool
		want      []result
	}{
		{
			name:      "wrong then right",
			passwords: []string{"wrong", sftptest.DefaultPassword},
			wantOK:    true,
			want: []result{
				{answer: true, attempt: 1},
				{attempt: 1, accepted: false},
				{answer: true, attempt: 2},
				{attempt: 2, accepted: true},
			},
		},
		{
			name:      "right first time",
			passwords: []string{sftptest.DefaultPassword},
			wantOK:    true,
			want: []result{
				{answer: true, attempt: 1},
				{attempt: 1, accepted: true},
			},
		},
		{
			name:      "always wrong",
			passwords: []string{"wrong"},
			want: []result{
				{answer: true, attempt: 1},
				{attempt: 1, accepted: false},
				{answer: true, attempt: 2},
				{attempt: 2, accepted: false},
				{answer: true, attempt: 3},
				{attempt: 3, accepted: false},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), nil)
			rec := &recorder{passwords: tt.passwords}
			f, err := Dial(context.Background(), noPasswordURL(srv, sftptest.DefaultUser, "/"), WithInsecureHostKey(), fs.WithCredentials(rec))
			if tt.wantOK {
				if err != nil {
					t.Fatal(err)
				}
				_ = f.Close()
			} else if !errors.Is(err, ErrAuth) {
				t.Fatalf("err = %v, want ErrAuth", err)
			}
			rec.mu.Lock()
			defer rec.mu.Unlock()
			if !equalResults(rec.events, tt.want) {
				t.Errorf("events = %+v, want %+v", rec.events, tt.want)
			}
		})
	}
}

func TestCredentialResultStaticPassword(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	var calls int
	var mu sync.Mutex
	// A helper that has no credentials: the password of the URL is used and
	// nothing is reported.
	helper := fs.NewHelper(fs.Helper{
		Result: func(context.Context, fs.CredentialRequest, bool) {
			mu.Lock()
			calls++
			mu.Unlock()
		},
	})
	f, err := Dial(context.Background(), urlFor(srv, "/"), WithInsecureHostKey(), fs.WithCredentials(helper))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Errorf("CredentialResult calls = %d, want 0", calls)
	}
}

func TestCredentialResultPassphrase(t *testing.T) {
	t.Parallel()
	signer, priv := newKey(t)
	enc := writeKey(t, priv, "open sesame")
	srv := start(t, testTree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	realm := "key:" + ssh.FingerprintSHA256(signer.PublicKey())
	tests := []struct {
		name      string
		passwords []string
		wantOK    bool
		want      []result
	}{
		{
			name:      "wrong then right",
			passwords: []string{"nope", "open sesame"},
			wantOK:    true,
			want: []result{
				{answer: true, realm: realm, attempt: 1},
				{realm: realm, attempt: 1, accepted: false},
				{answer: true, realm: realm, attempt: 2},
				{realm: realm, attempt: 2, accepted: true},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := &recorder{passwords: tt.passwords}
			// Decrypting runs bcrypt, which is slow under -race.
			f, err := Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(),
				WithIdentity(enc), WithTimeouts(5*time.Minute, 0, 0, 0), fs.WithCredentials(rec))
			if (err == nil) != tt.wantOK {
				t.Fatalf("err = %v, want ok = %v", err, tt.wantOK)
			}
			if f != nil {
				_ = f.Close()
			}
			rec.mu.Lock()
			defer rec.mu.Unlock()
			if !equalResults(rec.events, tt.want) {
				t.Errorf("events = %+v, want %+v", rec.events, tt.want)
			}
		})
	}
}

func equalResults(a, b []result) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
