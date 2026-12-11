package ftp

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

const anonPlainMessage = "ftp anonymous login without TLS"

// TestAnonymousPlainWarning: an anonymous login that ends up in plain text
// in the default mode is logged once per file system, however TLS was
// lost. A TLS server and an explicit tls=none log nothing of the kind.
func TestAnonymousPlainWarning(t *testing.T) {
	t.Parallel()
	refuseAuth := func(cmd, _ string) *ftptest.Fault {
		if cmd == "AUTH" {
			return &ftptest.Fault{Reply: "534 Policy requires no TLS"}
		}
		return nil
	}
	tests := []struct {
		name  string
		opts  ftptest.Options
		q     string
		roots bool
		want  int
	}{
		{name: "server without TLS", want: 1},
		{name: "AUTH answered with 534", opts: ftptest.Options{TLS: ftptest.TLSExplicit, Fault: refuseAuth}, want: 1},
		{name: "AUTH stripped from FEAT", opts: ftptest.Options{TLS: ftptest.TLSExplicit, Fault: stripFEATAuth}, want: 1},
		{name: "TLS server", opts: ftptest.Options{TLS: ftptest.TLSExplicit}, roots: true},
		{name: "tls=none", q: "tls=none"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := memStart(t, testTree(), &tc.opts)
				var log bytes.Buffer
				var mu sync.Mutex
				h := slog.NewTextHandler(&lockedWriter{w: &log, mu: &mu}, nil)
				opts := []fs.OpenOption{dial, fs.WithLogger(slog.New(h)), WithMaxConns(1)}
				if tc.roots {
					opts = append(opts, fs.WithRootCAs(srv.RootCAs))
				}
				f, err := Dial(context.Background(), urlFor(srv, "ftp", "/", tc.q), opts...)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = f.Close() }()
				for range 3 {
					if _, err := f.ReadFile("hello.txt"); err != nil {
						t.Fatal(err)
					}
					srv.DropAll() // the next read logs in again
				}
				mu.Lock()
				defer mu.Unlock()
				if got := strings.Count(log.String(), anonPlainMessage); got != tc.want {
					t.Errorf("%q logged %d times, want %d; log:\n%s", anonPlainMessage, got, tc.want, log.String())
				}
			})
		})
	}
}
