package webdav

import (
	"context"
	"errors"
	gofs "io/fs"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

func TestFakeCredentialResult(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		auth      davtest.AuthMode
		passwords []string
		want      []string
		wantErr   bool
	}{
		{name: "basic wrong then right", auth: davtest.AuthBasic, passwords: []string{"wrong", "secret"}, want: []string{"1:false", "2:true"}},
		{name: "digest wrong then right", auth: davtest.AuthDigest, passwords: []string{"wrong", "secret"}, want: []string{"1:false", "2:true"}},
		{name: "basic always wrong", auth: davtest.AuthBasic, passwords: []string{"wrong"}, want: []string{"1:false", "2:false", "3:false"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var (
				mu      sync.Mutex
				calls   int
				results []string
			)
			helper := fs.NewHelper(fs.Helper{
				Credentials: func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
					mu.Lock()
					defer mu.Unlock()
					pw := tt.passwords[min(calls, len(tt.passwords)-1)]
					calls++
					return fs.Credentials{Username: "user", Password: pw}, nil
				},
				Result: func(_ context.Context, req fs.CredentialRequest, accepted bool) {
					mu.Lock()
					defer mu.Unlock()
					results = append(results, strconv.Itoa(req.Attempt)+":"+strconv.FormatBool(accepted))
				},
			})
			so := &davtest.Options{Auth: tt.auth, Prefix: "/dav"}
			srv := davtest.NewServer(t, fakeTree(), so)
			f, err := Dial(context.Background(), srv.URL(), use(&Options{AllowInsecureAuth: true}), fs.WithCredentials(helper))
			if (err != nil) != tt.wantErr {
				t.Fatalf("Dial: %v, want error: %t", err, tt.wantErr)
			}
			if err != nil {
				if !errors.Is(err, fs.ErrAuth) || !errors.Is(err, gofs.ErrPermission) || fs.Classify(err) != fs.ClassAuth {
					t.Errorf("err = %v, class %v", err, fs.Classify(err))
				}
			} else {
				t.Cleanup(func() { _ = f.Close() })
				if _, err := f.ReadFile("a.txt"); err != nil {
					t.Fatal(err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(results, tt.want) {
				t.Errorf("results = %v, want %v", results, tt.want)
			}
		})
	}
}

func TestFakeAuthWithoutCredentials(t *testing.T) {
	t.Parallel()
	srv := davtest.NewServer(t, fakeTree(), &davtest.Options{Auth: davtest.AuthBasic, Prefix: "/dav"})
	_, err := Dial(context.Background(), srv.URL(), use(&Options{AllowInsecureAuth: true}))
	if !errors.Is(err, fs.ErrAuth) || !errors.Is(err, gofs.ErrPermission) || fs.Classify(err) != fs.ClassAuth {
		t.Errorf("err = %v, class %v", err, fs.Classify(err))
	}
}

func TestErrorUnauthorizedIsAuth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		err      *Error
		wantAuth bool
		wantPerm bool
	}{
		{"401", &Error{Op: "PROPFIND", Status: 401}, true, true},
		{"403", &Error{Op: "PROPFIND", Status: 403}, false, true},
		{"401 with cause", &Error{Op: "PROPFIND", Status: 401, Err: errors.New("x")}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := errors.Is(tt.err, fs.ErrAuth); got != tt.wantAuth {
				t.Errorf("errors.Is(err, fs.ErrAuth) = %v, want %v", got, tt.wantAuth)
			}
			if got := errors.Is(tt.err, fs.ErrPermission); got != tt.wantPerm {
				t.Errorf("errors.Is(err, fs.ErrPermission) = %v, want %v", got, tt.wantPerm)
			}
		})
	}
}
