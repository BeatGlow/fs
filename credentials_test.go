package fs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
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
		got, err := p.Credentials(context.Background(), CredentialRequest{Kind: "webdav", Attempt: tt.attempt})
		if !errors.Is(err, tt.wantErr) || got != tt.want {
			t.Errorf("Credentials(attempt %d) = %+v, %v, want %+v, %v", tt.attempt, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestOpenPassesConfig(t *testing.T) {
	t.Parallel()
	var got *OpenConfig
	Register("cfgprobe", func(_ context.Context, _ *url.URL, cfg *OpenConfig) (FS, error) {
		got = cfg
		return NewMemory(nil), nil
	})
	creds := StaticCredentials(Credentials{Username: "u"})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := Open(context.Background(), "cfgprobe://host/x", WithCredentials(creds), WithLogger(logger)); err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if got == nil || got.Credentials == nil || got.Logger != logger {
		t.Fatalf("Open() passed config %+v, want credentials and logger set", got)
	}
	if _, err := Open(context.Background(), "cfgprobe://host/y"); err != nil {
		t.Fatalf("Open() without options error = %v", err)
	}
	if got == nil || got.Credentials != nil || got.Logger != nil {
		t.Errorf("Open() without options passed %+v, want empty non-nil config", got)
	}
}
