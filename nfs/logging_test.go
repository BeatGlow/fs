package nfs

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	pfs "github.com/beatglow/fs"
	"github.com/beatglow/fs/nfs/internal/proto"
)

// logProbe returns a backend dialer whose backend logs one warning through
// the Logger the package hands it, which is how a real backend logs.
func logProbe() backendDialer {
	inner := dialFake(newFake(), "4.2")
	return func(ctx context.Context, cfg proto.Config, v string) (proto.Backend, error) {
		cfg.Logger.Warn(ctx, "probe")
		return inner(ctx, cfg, v)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// swapDefault makes a text handler on buf the slog default until the test
// ends. Tests that call it must not run in parallel.
func swapDefault(t *testing.T, buf *lockedBuffer) {
	t.Helper()
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
}

func TestLoggerRouting(t *testing.T) {
	var def, own lockedBuffer
	swapDefault(t, &def)
	l := slog.New(slog.NewTextHandler(&own, &slog.HandlerOptions{Level: slog.LevelDebug}))

	dial := func(opts ...pfs.OpenOption) {
		t.Helper()
		f, err := Dial(t.Context(), "nfs://example:2049/export", append(opts, withBackend(logProbe()))...)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	dial()
	if def.String() != "" {
		t.Errorf("without fs.WithLogger the default logger received %q", def.String())
	}

	dial(pfs.WithLogger(nil))
	got := def.String()
	for _, want := range []string{"probe", "fs.kind=nfs", "host=example:2049"} {
		if !strings.Contains(got, want) {
			t.Errorf("fs.WithLogger(nil): default logger output %q lacks %q", got, want)
		}
	}

	def.mu.Lock()
	def.b.Reset()
	def.mu.Unlock()
	dial(pfs.WithLogger(l))
	if def.String() != "" {
		t.Errorf("fs.WithLogger(l) also wrote to the default logger: %q", def.String())
	}
	if !strings.Contains(own.String(), "probe") {
		t.Errorf("fs.WithLogger(l): l received %q", own.String())
	}
}

func TestLoggerRoutingViaOpen(t *testing.T) {
	var own lockedBuffer
	l := slog.New(slog.NewTextHandler(&own, nil))
	var cfg pfs.OpenConfig
	cfg.Logger = l
	f, err := openConfig(t.Context(), mustURL(t, "nfs://h/export"), &cfg, logProbe())
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if !strings.Contains(own.String(), "probe") {
		t.Errorf("l received %q", own.String())
	}
}

func TestDialRejectsOtherKindOption(t *testing.T) {
	t.Parallel()
	_, err := Dial(t.Context(), "nfs://h/export", otherKind{})
	if err == nil || !strings.Contains(err.Error(), "does not apply") {
		t.Errorf("Dial error = %v, want ErrOptionKind", err)
	}
}

func TestDialRejectsOtherScheme(t *testing.T) {
	t.Parallel()
	if _, err := Dial(t.Context(), "http://h/export"); err == nil {
		t.Error("Dial accepted an http URL")
	}
}
