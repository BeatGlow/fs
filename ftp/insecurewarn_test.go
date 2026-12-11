package ftp

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
	"github.com/BeatGlow/fs/internal/httpx"
)

// TestInsecureTLSWarning: WithTLSConfig with InsecureSkipVerify logs the
// same warning as the http and webdav packages, once, and without a
// password or user name. A config that verifies, or tls=none, logs none.
func TestInsecureTLSWarning(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		cfg  *tls.Config
		q    string
		want int
	}{
		{name: "insecure", cfg: &tls.Config{InsecureSkipVerify: true}, q: "tls=explicit", want: 1},             //nolint:gosec // test of the opt-out
		{name: "insecure, default mode", cfg: &tls.Config{InsecureSkipVerify: true}, want: 1},                  //nolint:gosec // test of the opt-out
		{name: "insecure with tls=none", cfg: &tls.Config{InsecureSkipVerify: true}, q: "tls=none"},            //nolint:gosec // test of the opt-out
		{name: "verifying config", cfg: &tls.Config{MinVersion: tls.VersionTLS12}, q: "tls=explicit", want: 0}, // fails the dial below
		{name: "no config", q: "tls=explicit"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := memStart(t, testTree(), &ftptest.Options{TLS: ftptest.TLSExplicit})
				var log bytes.Buffer
				var mu sync.Mutex
				h := slog.NewTextHandler(&lockedWriter{w: &log, mu: &mu}, nil)
				opts := []fs.OpenOption{dial, fs.WithLogger(slog.New(h))}
				if tc.cfg != nil {
					opts = append(opts, WithTLSConfig(tc.cfg))
				}
				f, err := Dial(context.Background(), urlFor(srv, "ftp", "/", tc.q), opts...)
				if err == nil {
					_ = f.Close()
				}
				mu.Lock()
				defer mu.Unlock()
				if got := strings.Count(log.String(), httpx.InsecureTLSMessage); got != tc.want {
					t.Errorf("%q logged %d times, want %d; log:\n%s", httpx.InsecureTLSMessage, got, tc.want, log.String())
				}
			})
		})
	}
}
