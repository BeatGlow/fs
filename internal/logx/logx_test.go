package logx

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"strings"
	"testing"
)

func TestNilLoggerIsSilentAndCheap(t *testing.T) {
	// Not parallel: AllocsPerRun forbids it.
	var lg Logger
	if lg.Enabled(context.Background(), slog.LevelError) {
		t.Error("nil Logger Enabled() = true, want false")
	}
	allocs := testing.AllocsPerRun(100, func() {
		lg.Debug(context.Background(), "x", slog.String(KeyHost, "h"))
		lg.Warn(nil, "y") //nolint:staticcheck // nil ctx is supported
	})
	if allocs != 0 {
		t.Errorf("nil Logger allocs = %v, want 0", allocs)
	}
	if got := lg.With("a", 1); got.l != nil {
		t.Error("nil Logger With() enabled the logger")
	}
}

func TestLoggerWrites(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	l := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lg := New(l).With(KeyKind, "nfs")
	lg.Debug(context.Background(), "reconnect", slog.Int(KeyAttempt, 2))
	lg.Warn(nil, "tls off") //nolint:staticcheck // nil ctx is supported
	out := buf.String()
	for _, want := range []string{"reconnect", "attempt=2", "fs.kind=nfs", "tls off", "level=WARN"} {
		if !strings.Contains(out, want) {
			t.Errorf("log output %q lacks %q", out, want)
		}
	}
}

func TestLevelFiltering(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	lg := New(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	lg.Debug(context.Background(), "hidden")
	if buf.Len() != 0 {
		t.Errorf("Debug at Warn level wrote %q", buf.String())
	}
	if lg.Enabled(context.Background(), slog.LevelDebug) {
		t.Error("Enabled(Debug) = true at Warn level")
	}
}

func TestURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want string
	}{
		{in: "https://nas.local/music/", want: "https://nas.local/music/"},
		{in: "https://bob:secret@nas.local/music/", want: "https://nas.local/music/"}, //nolint:gosec // test URL, not a credential
		{in: "https://cdn.example/a.flac?X-Amz-Signature=abc&X-Amz-Credential=k", want: "https://cdn.example/a.flac"},
		{in: "http://h/?access_token=t", want: "http://h/"},
		{in: "http://h/x?", want: "http://h/x"},
		{in: "http://h/x#frag", want: "http://h/x"},
		{in: "http://h/a%20b/", want: "http://h/a%20b/"},
	}
	for _, tt := range tests {
		u, err := url.Parse(tt.in)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tt.in, err)
		}
		if got := URL(u); got != tt.want {
			t.Errorf("URL(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	if got := URL(nil); got != "" {
		t.Errorf("URL(nil) = %q, want empty", got)
	}
}
