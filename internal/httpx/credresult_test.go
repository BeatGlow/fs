package httpx

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
)

// resultLog is a credentials helper that answers passwords in order and
// records what it was told about them.
type resultLog struct {
	user      string   // user name answered; "u" when empty
	passwords []string // answered in turn; the last one repeats
	err       error    // returned instead of an answer when set

	mu      sync.Mutex
	calls   int
	results []string // "attempt:accepted" in the order reported
}

func (l *resultLog) Credentials(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return fs.Credentials{}, l.err
	}
	pw := l.passwords[min(l.calls, len(l.passwords)-1)]
	l.calls++
	user := l.user
	if user == "" {
		user = "u"
	}
	return fs.Credentials{Username: user, Password: pw}, nil
}

func (l *resultLog) CredentialResult(_ context.Context, req fs.CredentialRequest, accepted bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, fmt.Sprintf("%d:%t", req.Attempt, accepted))
}

func (l *resultLog) got() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.results)
}

func TestCredentialResult(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		pw    []string
		err   error
		wantE bool
		want  []string
	}{
		{name: "right first time", pw: []string{"p"}, want: []string{"1:true"}},
		{name: "wrong then right", pw: []string{"bad", "p"}, want: []string{"1:false", "2:true"}},
		{name: "always wrong", pw: []string{"bad"}, wantE: true, want: []string{"1:false", "2:false", "3:false"}},
		{name: "no credentials", err: fs.ErrNoCredentials, wantE: true},
		{name: "provider error", err: errors.New("keychain locked"), wantE: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var ch atomic.Int32
			srv := basicServer(t, false, &ch)
			log := &resultLog{passwords: tt.pw, err: tt.err}
			c := newTestClient(t, Config{Auth: &Auth{Credentials: log, AllowInsecureAuth: true}})
			_, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
			if (err != nil) != tt.wantE {
				t.Fatalf("err = %v, want error: %t", err, tt.wantE)
			}
			if got := log.got(); !slices.Equal(got, tt.want) {
				t.Errorf("results = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCredentialResultCachedAnswerNotReportedAgain(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	log := &resultLog{passwords: []string{"p"}}
	c := newTestClient(t, Config{Auth: &Auth{Credentials: log, AllowInsecureAuth: true}})
	for range 3 {
		if status, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 {
			t.Fatal(status, err)
		}
	}
	if got := log.got(); !slices.Equal(got, []string{"1:true"}) {
		t.Errorf("results = %v, want [1:true]", got)
	}
}

func TestCredentialResultConcurrent(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	log := &resultLog{passwords: []string{"p"}}
	c := newTestClient(t, Config{Auth: &Auth{Credentials: log, AllowInsecureAuth: true}})
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if status, _, err := do(t, c, newReq(t, "GET", srv.URL, "")); err != nil || status != 200 {
				t.Error(status, err)
			}
		})
	}
	wg.Wait()
	if got := log.got(); !slices.Equal(got, []string{"1:true"}) {
		t.Errorf("results = %v, want exactly [1:true]", got)
	}
}

func TestCredentialResultDigest(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		pw   string
		want []string
	}{
		{name: "accepted", pw: "Circle of Life", want: []string{"1:true"}},
		{name: "rejected", pw: "bad", want: []string{"1:false", "2:false", "3:false"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, srv := newDigestServer(t, "SHA-256")
			log := &resultLog{user: "Mufasa", passwords: []string{tt.pw}}
			c := newTestClient(t, Config{Auth: &Auth{Credentials: log}})
			_, _, _ = do(t, c, newReq(t, "GET", srv.URL, ""))
			if got := log.got(); !slices.Equal(got, tt.want) {
				t.Errorf("results = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAuthErrorClasses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		is   []error
		not  []error
		want fs.Class
	}{
		{name: "failed", err: ErrAuthFailed, is: []error{fs.ErrAuth, fs.ErrPermission}, not: []error{errors.ErrUnsupported}, want: fs.ClassAuth},
		{name: "unsupported", err: ErrAuthUnsupported, is: []error{fs.ErrPermission, errors.ErrUnsupported}, not: []error{fs.ErrAuth}, want: fs.ClassUnsupported},
		{name: "wrapped failed", err: fmt.Errorf("GET x: %w", ErrAuthFailed), is: []error{fs.ErrAuth}, want: fs.ClassAuth},
		{name: "status 401", err: &Error{Status: 401}, is: []error{fs.ErrAuth, fs.ErrPermission}, want: fs.ClassAuth},
		{name: "status 403", err: &Error{Status: 403}, is: []error{fs.ErrPermission}, not: []error{fs.ErrAuth}, want: fs.ClassPermission},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, target := range tt.is {
				if !errors.Is(tt.err, target) {
					t.Errorf("errors.Is(err, %v) = false, want true", target)
				}
			}
			for _, target := range tt.not {
				if errors.Is(tt.err, target) {
					t.Errorf("errors.Is(err, %v) = true, want false", target)
				}
			}
			if got := fs.Classify(tt.err); got != tt.want {
				t.Errorf("Classify = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAuthFailedClassFromServer(t *testing.T) {
	t.Parallel()
	var ch atomic.Int32
	srv := basicServer(t, false, &ch)
	log := &resultLog{passwords: []string{"bad"}}
	c := newTestClient(t, Config{Auth: &Auth{Credentials: log, AllowInsecureAuth: true}})
	_, _, err := do(t, c, newReq(t, "GET", srv.URL, ""))
	if !errors.Is(err, fs.ErrAuth) || !errors.Is(err, fs.ErrPermission) || fs.Classify(err) != fs.ClassAuth {
		t.Errorf("err = %v, class %v", err, fs.Classify(err))
	}
}
