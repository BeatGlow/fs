//go:build integration

package sftp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp"
)

// TestIntegrationLimitsRefused runs against sshd with the external
// sftp-server, started with -l VERBOSE and a deny list that holds the
// limits request (test/integration/sftp-limits). That server answers the
// limits@openssh.com request with a failure. The client must fall back to its
// own read size, cope with whatever read length the server really serves,
// and still return the right bytes.
func TestIntegrationLimitsRefused(t *testing.T) {
	tests := []struct {
		name string
		opts []fs.OpenOption
	}{
		{"defaults", nil},
		{"rsize 1MiB", []fs.OpenOption{sftp.WithReadSize(1 << 20)}},
		{"rsize 4096", []fs.OpenOption{sftp.WithReadSize(4096)}},
		{"no read-ahead", []fs.OpenOption{sftp.WithReadAhead(-1)}},
		{"one request in flight", []fs.OpenOption{sftp.WithConnLimits(1, 0)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			var sink logSink
			logger := slog.New(slog.NewTextHandler(&sink, &slog.HandlerOptions{Level: slog.LevelDebug}))
			opts := append([]fs.OpenOption{fs.WithLogger(logger)}, tt.opts...)
			f, _ := dialScenario(ctx, t, "SFTP_TEST_LIMITS_ADDR", opts...)

			// Whether the server announced limits at all is the server's
			// choice; the library logs a refusal at Debug. Report it, so a
			// reader of -v sees which path ran.
			t.Logf("limits query refused (debug record seen): %v", strings.Contains(sink.String(), "limits query refused"))

			want, err := f.ReadFile("big.bin.sha256")
			if err != nil {
				t.Fatal(err)
			}
			all, err := f.ReadFileContext(ctx, "big.bin")
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if got := sha256Hex(all); got != strings.TrimSpace(string(want)) {
				t.Fatalf("ReadFile sha256 = %s, want %s", got, want)
			}

			file, err := f.OpenContext(ctx, "big.bin")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			h := sha256.New()
			n, err := io.Copy(h, fs.NewReader(ctx, file))
			if err != nil || n != int64(len(all)) {
				t.Fatalf("Copy = %d, %v; want %d bytes", n, err, len(all))
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != strings.TrimSpace(string(want)) {
				t.Errorf("Copy sha256 = %s, want %s", got, want)
			}

			// Ranges that start and end off the read-size boundaries.
			ra := file.(io.ReaderAt)
			for _, r := range [][2]int{{0, 1}, {1, 70000}, {65535, 65537}, {300000, 1 << 20}, {len(all) - 100000, 100000}} {
				buf := make([]byte, r[1])
				if got, err := ra.ReadAt(buf, int64(r[0])); err != nil || got != r[1] {
					t.Fatalf("ReadAt(%d, %d) = %d, %v", r[1], r[0], got, err)
				}
				if !bytes.Equal(buf, all[r[0]:r[0]+r[1]]) {
					t.Fatalf("ReadAt(%d, %d) returned the wrong bytes", r[1], r[0])
				}
			}
		})
	}
}
