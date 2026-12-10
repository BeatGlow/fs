package http_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuf) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

func debugLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// swapDefault makes a debug-level logger on buf the slog default until the
// test ends. Tests that call it must not be parallel.
func swapDefault(t *testing.T, buf *syncBuf) {
	t.Helper()
	old := slog.Default()
	slog.SetDefault(debugLogger(buf))
	t.Cleanup(func() { slog.SetDefault(old) })
}

// TestLoggerRouting: without fs.WithLogger nothing is logged, not even the
// insecure-TLS warning; fs.WithLogger(nil) uses slog.Default; fs.WithLogger(l)
// uses l.
func TestLoggerRouting(t *testing.T) {
	var def, own syncBuf
	swapDefault(t, &def)
	srv := idxtest.NewTLS(tree(), idxtest.Options{})
	t.Cleanup(srv.Close)

	dial := func(opts ...pfs.OpenOption) {
		t.Helper()
		f, err := http.Dial(t.Context(), srv.URL+"/", append(opts, http.WithInsecure())...)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}

	dial()
	if got := def.String(); got != "" {
		t.Errorf("no fs.WithLogger: default logger received %q", got)
	}

	dial(pfs.WithLogger(nil))
	got := def.String()
	for _, want := range []string{"TLS certificate verification is disabled", "fs.kind=http", "host=127.0.0.1:"} {
		if !strings.Contains(got, want) {
			t.Errorf("fs.WithLogger(nil): default logger output lacks %q:\n%s", want, got)
		}
	}

	def.Reset()
	dial(pfs.WithLogger(debugLogger(&own)))
	if got := def.String(); got != "" {
		t.Errorf("fs.WithLogger(l) also wrote to the default logger: %q", got)
	}
	if !strings.Contains(own.String(), "TLS certificate verification is disabled") {
		t.Errorf("fs.WithLogger(l): l received %q", own.String())
	}
}

func TestInsecureAuthWarning(t *testing.T) {
	t.Parallel()
	srv := basicServer(t)
	var own syncBuf
	creds := pfs.StaticCredentials(pfs.Credentials{Username: "test", Password: "secret"})
	f, err := http.Dial(t.Context(), srv.URL+"/", http.WithInsecureAuth(), pfs.WithCredentials(creds), pfs.WithLogger(debugLogger(&own)))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if !strings.Contains(own.String(), "level=WARN") || !strings.Contains(own.String(), "plain http") {
		t.Errorf("no insecure-auth warning: %s", own.String())
	}
}

// TestNoSecretsInLogs runs authentication, with a provider and with URL
// userinfo, under a Debug handler and checks that no password is logged.
func TestNoSecretsInLogs(t *testing.T) {
	t.Parallel()
	srv := basicServer(t)
	var out syncBuf
	l := debugLogger(&out)
	creds := pfs.StaticCredentials(pfs.Credentials{Username: "test", Password: "secret"})

	f, err := http.Dial(t.Context(), srv.URL+"/", http.WithInsecureAuth(), pfs.WithCredentials(creds), pfs.WithLogger(l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadFile("a b.txt"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	u, _ := url.Parse(srv.URL + "/")
	u.User = url.UserPassword("test", "secret")
	for _, uu := range []string{u.String(), strings.Replace(u.String(), "secret", "wrongPW9", 1)} {
		g, err := http.Dial(t.Context(), uu, http.WithInsecureAuth(), pfs.WithLogger(l))
		if err == nil {
			_ = g.Close()
		}
	}
	got := out.String()
	if got == "" {
		t.Fatal("nothing was logged at Debug level")
	}
	for _, secret := range []string{"secret", "wrongPW9", "dGVzdDpzZWNyZXQ", "Authorization", "test:"} {
		if strings.Contains(got, secret) {
			t.Errorf("log output contains %q:\n%s", secret, got)
		}
	}
}
