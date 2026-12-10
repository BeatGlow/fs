package webdav

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	pfs "github.com/beatglow/fs"
	"github.com/beatglow/fs/webdav/internal/davtest"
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
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("DAV", "1") }))
	defer srv.Close()

	dial := func(opts ...pfs.OpenOption) {
		t.Helper()
		f, err := Dial(t.Context(), srv.URL+"/", append(opts, WithInsecure())...)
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
	for _, want := range []string{"TLS certificate verification is disabled", "fs.kind=webdav", "host=127.0.0.1:"} {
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
	var own syncBuf
	creds := pfs.StaticCredentials(pfs.Credentials{Username: "user", Password: "secret"})
	fakeFS(t, &davtest.Options{Auth: davtest.AuthBasic}, &Options{AllowInsecureAuth: true}, pfs.WithCredentials(creds), pfs.WithLogger(debugLogger(&own)))
	if !strings.Contains(own.String(), "level=WARN") || !strings.Contains(own.String(), "plain http") {
		t.Errorf("no insecure-auth warning: %s", own.String())
	}
}

// TestNoSecretsInLogs runs authentication, with a provider and with URL
// userinfo, under a Debug handler and checks that no password is logged.
func TestNoSecretsInLogs(t *testing.T) {
	t.Parallel()
	var out syncBuf
	l := debugLogger(&out)
	creds := pfs.StaticCredentials(pfs.Credentials{Username: "user", Password: "secret"})
	f, srv := fakeFS(t, &davtest.Options{Auth: davtest.AuthBasic}, &Options{AllowInsecureAuth: true}, pfs.WithCredentials(creds), pfs.WithLogger(l))
	if _, err := f.ReadFile("a.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadDir("."); err != nil {
		t.Fatal(err)
	}
	withUser := strings.Replace(srv.URL(), "://", "://user:secret@", 1)
	wrong := strings.Replace(srv.URL(), "://", "://user:wrongPW9@", 1)
	for _, u := range []string{withUser, wrong} {
		g, err := Dial(context.Background(), u, WithInsecureAuth(), pfs.WithLogger(l))
		if err == nil {
			_ = g.Close()
		}
	}
	got := out.String()
	if got == "" {
		t.Fatal("nothing was logged at Debug level")
	}
	for _, secret := range []string{"secret", "wrongPW9", "dXNlcjpzZWNyZXQ", "Authorization"} {
		if strings.Contains(got, secret) {
			t.Errorf("log output contains %q:\n%s", secret, got)
		}
	}
}

func TestDialRejectsOptionOfAnotherKind(t *testing.T) {
	t.Parallel()
	_, err := Dial(t.Context(), "http://127.0.0.1:1/", otherKind{})
	if err == nil || !strings.Contains(err.Error(), "does not apply") {
		t.Errorf("Dial err = %v, want ErrOptionKind", err)
	}
}

type otherKind struct{}

func (otherKind) ApplyOpen(c *pfs.OpenConfig) { c.AddProtocolOption("x", "nfs") }
