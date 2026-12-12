package http_test

import (
	"context"
	"errors"
	gofs "io/fs"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
)

func TestAuth_CredentialResult(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		passwords []string
		want      []string
		wantErr   bool
	}{
		{name: "wrong then right", passwords: []string{"wrong", "secret"}, want: []string{"1:false", "2:true"}},
		{name: "right first time", passwords: []string{"secret"}, want: []string{"1:true"}},
		{name: "always wrong", passwords: []string{"wrong"}, want: []string{"1:false", "2:false", "3:false"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := basicServer(t)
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
					return fs.Credentials{Username: "test", Password: pw}, nil
				},
				Result: func(_ context.Context, req fs.CredentialRequest, accepted bool) {
					mu.Lock()
					defer mu.Unlock()
					results = append(results, strconv.Itoa(req.Attempt)+":"+strconv.FormatBool(accepted))
				},
			})
			f, err := http.Dial(t.Context(), srv.URL+"/", with(http.Options{AllowInsecureAuth: true}), fs.WithCredentials(helper))
			if (err != nil) != tt.wantErr {
				t.Fatalf("Dial: %v, want error: %t", err, tt.wantErr)
			}
			if err != nil {
				if !errors.Is(err, fs.ErrAuth) || !errors.Is(err, gofs.ErrPermission) || fs.Classify(err) != fs.ClassAuth {
					t.Errorf("err = %v, class %v", err, fs.Classify(err))
				}
			} else if _, err := f.ReadFile("a b.txt"); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(results, tt.want) {
				t.Errorf("results = %v, want %v", results, tt.want)
			}
		})
	}
}

func TestAuth_StaticURLPasswordReportsNothing(t *testing.T) {
	t.Parallel()
	srv := basicServer(t)
	u, _ := url.Parse(srv.URL + "/")
	u.User = url.UserPassword("test", "secret")
	// The URL password is a static fallback, used only without a provider,
	// so there is no observer to call.
	if _, err := http.Dial(t.Context(), u.String(), with(http.Options{AllowInsecureAuth: true})); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("test", "wrong")
	_, err := http.Dial(t.Context(), u.String(), with(http.Options{AllowInsecureAuth: true}))
	if !errors.Is(err, fs.ErrAuth) || !errors.Is(err, gofs.ErrPermission) || fs.Classify(err) != fs.ClassAuth {
		t.Errorf("wrong URL password: err = %v, class %v", err, fs.Classify(err))
	}
}
