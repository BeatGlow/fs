package ftp

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// drip is a server that sends one byte every 20 ms, well inside any
// DataTimeout the tests use, so only a total bound can stop it.
func drip() *ftptest.Options {
	return &ftptest.Options{ChunkSize: 1, ChunkDelay: 20 * time.Millisecond}
}

func TestListTimeout(t *testing.T) {
	t.Parallel()
	m := fstest.MapFS{}
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		m["dir/"+n+".txt"] = &fstest.MapFile{Data: []byte("x"), Mode: 0o644, ModTime: modTime}
	}
	for _, tc := range []struct {
		name string
		opts *ftptest.Options
	}{
		{name: "mlsd", opts: drip()},
		{name: "list", opts: func() *ftptest.Options { o := drip(); o.NoMLSD = true; return o }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := memStart(t, m, tc.opts)
				f := memDial(t, srv, dial, "/", WithTimeouts(0, 0, time.Second, -1), WithListTimeout(300*time.Millisecond))
				t0 := time.Now()
				_, err := f.ReadDir("dir")
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("ReadDir error = %v, want a deadline error", err)
				}
				// The drip would run for minutes without the limit. The clock
				// is the bubble's, so the bound is exact.
				if d := time.Since(t0); d > 400*time.Millisecond {
					t.Errorf("ReadDir took %v with listtimeout=300ms", d)
				}
				// The file system still works afterwards.
				if _, err := f.Stat("dir"); err != nil && !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("Stat after the timeout: %v", err)
				}
			})
		})
	}
}

// TestListTimeoutKeepsListing: when the listing is complete and the probes
// run out of time, the entries are still returned.
func TestListTimeoutKeepsListing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := manyFiles(300)
		srv, dial := memStart(t, m, &ftptest.Options{
			NoMLSD: true, ListFormat: ftptest.ListGarbage,
			Fault: func(cmd, _ string) *ftptest.Fault {
				if cmd == "CWD" {
					time.Sleep(5 * time.Millisecond) // 300 probes take much longer than the bound
				}
				return nil
			},
		})
		f := memDial(t, srv, dial, "/", WithListTimeout(400*time.Millisecond))
		ents, err := f.ReadDir(".")
		if err != nil || len(ents) != 300 {
			t.Fatalf("ReadDir = %d entries, %v; want 300 entries from a listing whose probes timed out", len(ents), err)
		}
	})
}

func TestWholeFileTimeout(t *testing.T) {
	t.Parallel()
	m := fstest.MapFS{"small": {Data: content(3, 4096), Mode: 0o644, ModTime: modTime}}
	// CallTimeout 500ms plus 4096 bytes at 4 KiB/s is 1.5s; the server
	// needs 80s.
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, f *FS) error
	}{
		{"ReadFile", func(_ *testing.T, f *FS) error {
			_, err := f.ReadFile("small")
			return err
		}},
		{"small file", func(t *testing.T, f *FS) error {
			file, err := f.Open("small")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			_, err = file.Read(make([]byte, 10))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := memStart(t, m, drip())
				f := memDial(t, srv, dial, "/", WithTimeouts(0, 500*time.Millisecond, time.Second, -1))
				t0 := time.Now()
				err := tc.run(t, f)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("%s error = %v, want a deadline error", tc.name, err)
				}
				// The bubble's clock is exact: the deadline is 1.5s.
				if d := time.Since(t0); d > 2*time.Second {
					t.Errorf("%s took %v, want about 1.5s", tc.name, d)
				}
			})
		})
	}
}

func TestWholeFileTimeoutValues(t *testing.T) {
	t.Parallel()
	c := &core{opts: Options{CallTimeout: 30 * time.Second, MaxReadFile: 256 << 20}}
	tests := []struct {
		name  string
		n     int64
		known bool
		want  time.Duration
	}{
		{name: "empty", n: 0, known: true, want: 30 * time.Second},
		{name: "1 MiB", n: 1 << 20, known: true, want: 30*time.Second + 256*time.Second},
		{name: "unknown uses the limit", n: 0, known: false, want: 30*time.Second + (256<<20)/minThroughput*time.Second},
	}
	for _, tc := range tests {
		if got := c.wholeFileTimeout(tc.n, tc.known); got != tc.want {
			t.Errorf("%s: wholeFileTimeout(%d, %v) = %v, want %v", tc.name, tc.n, tc.known, got, tc.want)
		}
	}
	c.opts.MaxReadFile = 1<<63 - 1
	if got := c.wholeFileTimeout(0, false); got <= 0 || got > 8*24*time.Hour {
		t.Errorf("huge limit: %v, want capped and positive", got)
	}
}
