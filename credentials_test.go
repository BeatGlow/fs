package fs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStaticCredentials(t *testing.T) {
	t.Parallel()
	want := Credentials{Username: "u", Password: "p", Domain: "d"}
	p := StaticCredentials(want)
	tests := []struct {
		attempt int
		want    Credentials
		wantErr error
	}{
		{attempt: 1, want: want},
		{attempt: 2, wantErr: ErrNoCredentials},
	}
	for _, tt := range tests {
		got, err := p.Credentials(context.Background(), CredentialRequest{Attempt: tt.attempt})
		if !errors.Is(err, tt.wantErr) || got != tt.want {
			t.Errorf("Credentials(attempt %d) = %+v, %v, want %+v, %v", tt.attempt, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestOpenPassesConfig(t *testing.T) {
	t.Parallel()
	var got *OpenConfig
	kind := probeKind("cfgprobe")
	Register(kind, func(_ context.Context, _ *url.URL, cfg *OpenConfig) (FS, error) {
		got = cfg
		return NewMemory(nil), nil
	})
	creds := StaticCredentials(Credentials{Username: "u"})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := Open(context.Background(), kind+"://host/x", WithCredentials(creds), WithLogger(logger)); err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if got == nil || got.Credentials == nil || got.Logger != logger {
		t.Fatalf("Open() passed config %+v, want credentials and logger set", got)
	}
	if _, err := Open(context.Background(), kind+"://host/y"); err != nil {
		t.Fatalf("Open() without options error = %v", err)
	}
	if got == nil || got.Credentials != nil || got.Logger != nil {
		t.Errorf("Open() without options passed %+v, want empty non-nil config", got)
	}
}

// probeSeq numbers the kinds the tests register, since a kind can be
// registered only once per process and -count runs a test again.
var probeSeq atomic.Int64

// probeKind returns a kind that no other test run has registered.
func probeKind(prefix string) string {
	return prefix + strconv.FormatInt(probeSeq.Add(1), 10)
}

type probeOption struct {
	n     int
	kinds []string
}

func (p probeOption) ApplyOpen(c *OpenConfig) { c.AddProtocolOption(p, p.kinds...) }

func TestOpenProtocolOptions(t *testing.T) {
	t.Parallel()
	var got []any
	kind := probeKind("optprobe")
	Register(kind, func(_ context.Context, _ *url.URL, cfg *OpenConfig) (FS, error) {
		got = cfg.ProtocolOptions(strings.ToUpper(kind[:1]) + kind[1:])
		return NewMemory(nil), nil
	})
	a := probeOption{n: 1, kinds: []string{kind, kind + "s"}}
	b := probeOption{n: 2, kinds: []string{strings.ToUpper(kind)}}
	if _, err := Open(context.Background(), kind+"://h/", a, nil, b); err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if len(got) != 2 || got[0].(probeOption).n != 1 || got[1].(probeOption).n != 2 {
		t.Errorf("ProtocolOptions() = %v, want options 1 and 2 in order", got)
	}
	wrong := probeOption{n: 3, kinds: []string{"nfs"}}
	if _, err := Open(context.Background(), kind+"://h/", wrong); !errors.Is(err, ErrOptionKind) {
		t.Errorf("Open() with foreign option error = %v, want ErrOptionKind", err)
	}
}

// TestCredentialsL9Redacted checks that no formatting path prints the
// password.
func TestCredentialsL9Redacted(t *testing.T) {
	t.Parallel()
	c := Credentials{Username: "bob", Password: "s3cret", Domain: "D"}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "creds", c)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "creds", c)
	for _, out := range []string{
		fmt.Sprint(c), fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c),
		fmt.Sprint(&c), buf.String(),
	} {
		if strings.Contains(out, "s3cret") {
			t.Errorf("password leaked: %s", out)
		}
		if !strings.Contains(out, "bob") {
			t.Errorf("username missing: %s", out)
		}
	}
}

func TestWithLoggerNilMeansDefault(t *testing.T) {
	t.Parallel()
	var cfg OpenConfig
	WithLogger(nil).ApplyOpen(&cfg)
	if cfg.Logger != slog.Default() {
		t.Errorf("WithLogger(nil) set %p, want slog.Default() %p", cfg.Logger, slog.Default())
	}
	var none OpenConfig
	if none.Logger != nil {
		t.Error("OpenConfig without WithLogger has a logger")
	}
}
