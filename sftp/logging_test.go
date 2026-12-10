package sftp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"

	pfs "github.com/beatglow/fs"
	"github.com/beatglow/fs/sftp/internal/sftptest"
	"github.com/beatglow/fs/sftp/internal/wire"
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

// exercise runs enough operations to log connects, retries and reconnects.
func exercise(t *testing.T, srv *sftptest.Server, opts ...pfs.OpenOption) {
	t.Helper()
	f, err := Dial(context.Background(), urlFor(srv, "/"), append([]pfs.OpenOption{WithAgent(AgentOff)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1000)
	_, _ = file.(io.ReaderAt).ReadAt(buf, 0)
	srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", Times: 1, Drop: true})
	_, _ = f.Stat("hello.txt") // drop, reconnect, retry
	_ = file.Close()
}

// TestLoggerRouting: without fs.WithLogger nothing is logged, not even the
// insecure host key warning; fs.WithLogger(nil) uses slog.Default;
// fs.WithLogger(l) uses l.
func TestLoggerRouting(t *testing.T) {
	var def, own syncBuf
	swapDefault(t, &def)
	srv := start(t, testTree(), nil)

	exercise(t, srv, WithInsecureHostKey())
	if got := def.String(); got != "" {
		t.Fatalf("logged without fs.WithLogger:\n%s", got)
	}

	exercise(t, srv, WithInsecureHostKey(), pfs.WithLogger(nil))
	got := def.String()
	for _, want := range []string{"sftp connected", "host key verification is disabled", "level=WARN", "reconnected", "retry after lost connection"} {
		if !strings.Contains(got, want) {
			t.Errorf("default logger lacks %q:\n%s", want, got)
		}
	}

	def = syncBuf{}
	exercise(t, srv, WithInsecureHostKey(), pfs.WithLogger(debugLogger(&own)))
	if def.String() != "" {
		t.Fatalf("explicit logger leaked to the default:\n%s", def.String())
	}
	if !strings.Contains(own.String(), "fs.kind=sftp") || !strings.Contains(own.String(), "host="+srv.Addr()) {
		t.Fatalf("explicit logger lacks the kind and host attributes:\n%s", own.String())
	}
}

func TestNoSecretsInLogsOrErrors(t *testing.T) {
	t.Parallel()
	const secret = "s3cr3t-Passw0rd"
	srv := start(t, testTree(), &sftptest.Options{Users: map[string]string{"alice": secret}})
	var buf syncBuf
	u := url.URL{Scheme: "sftp", User: url.UserPassword("alice", secret), Host: srv.Addr(), Path: "/"}

	f, err := Dial(context.Background(), u.String(), WithInsecureHostKey(), WithAgent(AgentOff), pfs.WithLogger(debugLogger(&buf)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.ReadFile("hello.txt")
	_, err = f.ReadFile("missing")
	if err != nil && strings.Contains(err.Error(), secret) {
		t.Errorf("error leaks the password: %v", err)
	}
	_ = f.Close()

	// A provider's answer is just as secret, wrong or right.
	prov := pfs.StaticCredentials(pfs.Credentials{Username: "alice", Password: secret + "-wrong"})
	_, err = Dial(context.Background(), noPasswordURL(srv, "alice", "/"), WithInsecureHostKey(), WithAgent(AgentOff),
		pfs.WithCredentials(prov), pfs.WithLogger(debugLogger(&buf)))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("err = %v", err)
	}
	// Bad URLs do not echo the password either.
	_, err = Dial(context.Background(), "sftp://alice:"+secret+"@"+srv.Addr()+"/?bogus=1", pfs.WithLogger(debugLogger(&buf)))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("bad URL error = %v", err)
	}
	if strings.Contains(buf.String(), secret) {
		t.Errorf("log leaks the password:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "sftp connected") {
		t.Errorf("expected debug records, got:\n%s", buf.String())
	}
}
