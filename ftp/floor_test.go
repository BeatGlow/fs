package ftp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestThroughputFloor: a server that sends a byte every 20 ms never trips
// the per-read DataTimeout, so only the floor of 4 KiB/s plus CallTimeout
// ends a ReadAt, a skip or a ReadFile of unknown size.
func TestThroughputFloor(t *testing.T) {
	t.Parallel()
	m := fstest.MapFS{"f": {Data: content(31, 400), Mode: 0o644, ModTime: modTime}}
	slow := drip()
	unknown := drip()
	unknown.NoMLSD, unknown.NoSIZE, unknown.ListFormat = true, true, ftptest.ListGarbage
	tests := []struct {
		name string
		srv  *ftptest.Options
		run  func(f *FS) error
	}{
		{name: "ReadAt fills the buffer", srv: slow, run: func(f *FS) error {
			file, err := f.Open("f")
			if err != nil {
				return err
			}
			defer func() { _ = file.Close() }()
			_, err = file.(io.ReaderAt).ReadAt(make([]byte, 200), 0)
			return err
		}},
		{name: "skip", srv: slow, run: func(f *FS) error {
			file, err := f.Open("f")
			if err != nil {
				return err
			}
			defer func() { _ = file.Close() }()
			ra := file.(io.ReaderAt)
			if _, err := ra.ReadAt(make([]byte, 1), 0); err != nil {
				return err
			}
			_, err = ra.ReadAt(make([]byte, 1), 300) // skips 299 bytes
			return err
		}},
		{name: "sequential Read", srv: slow, run: func(f *FS) error {
			file, err := f.Open("f")
			if err != nil {
				return err
			}
			defer func() { _ = file.Close() }()
			buf := make([]byte, 16)
			for {
				if _, err := file.Read(buf); err != nil {
					return err
				}
			}
		}},
		{name: "ReadFile of unknown size", srv: unknown, run: func(f *FS) error {
			_, err := f.ReadFile("f")
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := memStart(t, m, tc.srv)
				f := memDial(t, srv, dial, "/", WithTimeouts(0, 500*time.Millisecond, time.Second, -1),
					WithReads(1<<20, -1))
				t0 := time.Now()
				err := tc.run(f)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("error = %v, want a deadline error", err)
				}
				// About CallTimeout (500ms); the bubble's clock is exact,
				// so only the floor's few seconds of grace are allowed.
				if d := time.Since(t0); d > 2*time.Second {
					t.Errorf("took %v, want about CallTimeout (500ms)", d)
				}
			})
		})
	}
}

// TestFloorAllowsFastTransfers: 16 KiB/s is above the floor, so the read
// of a file that takes longer than CallTimeout goes through.
func TestFloorAllowsFastTransfers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		data := content(32, 24<<10)
		m := fstest.MapFS{"f": {Data: data, Mode: 0o644, ModTime: modTime}}
		srv, dial := memStart(t, m, &ftptest.Options{ChunkSize: 1 << 10, ChunkDelay: 50 * time.Millisecond})
		// 24 KiB at 20 KiB/s takes 1.2 s; CallTimeout is 500 ms and the floor
		// adds 6 s for the bytes.
		f := memDial(t, srv, dial, "/", WithTimeouts(0, 500*time.Millisecond, time.Second, -1), WithReads(0, -1))
		got, err := f.ReadFile("f")
		if err != nil || len(got) != len(data) {
			t.Fatalf("ReadFile = %d bytes, %v; want %d bytes", len(got), err, len(data))
		}
		file, err := f.Open("f")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		p := make([]byte, len(data))
		if n, err := file.(io.ReaderAt).ReadAt(p, 0); err != nil || n != len(p) {
			t.Errorf("ReadAt = %d bytes, %v; want %d bytes", n, err, len(p))
		}
	})
}

// TestFloorIgnoresCallerPauses: time between Read calls is the caller's,
// not the server's, so a decoder that pauses between reads of a fast
// stream is not cut for being slow.
func TestFloorIgnoresCallerPauses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		data := content(33, 8<<10)
		m := fstest.MapFS{"f": {Data: data, Mode: 0o644, ModTime: modTime}}
		srv, dial := memStart(t, m, &ftptest.Options{ChunkSize: 1 << 10})
		f := memDial(t, srv, dial, "/", WithTimeouts(0, 500*time.Millisecond, time.Second, -1),
			WithIdle(0, 0, time.Hour), WithReads(0, -1))
		file, err := f.Open("f")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		var got []byte
		buf := make([]byte, 1<<10)
		for {
			n, err := file.Read(buf)
			got = append(got, buf[:n]...)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("Read after %d bytes: %v", len(got), err)
			}
			time.Sleep(10 * time.Second)
		}
		if !bytes.Equal(got, data) {
			t.Errorf("read %d bytes, want %d identical bytes", len(got), len(data))
		}
	})
}

func TestFloorAllowed(t *testing.T) {
	t.Parallel()
	fl := &floor{grace: 30 * time.Second}
	tests := []struct {
		n    int64
		want time.Duration
	}{
		{n: 0, want: 30 * time.Second},
		{n: minThroughput, want: 31 * time.Second},
		{n: minThroughput / 2, want: 30*time.Second + 500*time.Millisecond},
		{n: math.MaxInt64, want: 30*time.Second + maxWholeFileTimeout},
	}
	for _, tc := range tests {
		if got := fl.allowed(tc.n); got != tc.want {
			t.Errorf("allowed(%d) = %v, want %v", tc.n, got, tc.want)
		}
	}
	huge := &floor{grace: math.MaxInt64}
	if got := huge.allowed(math.MaxInt64); got != math.MaxInt64 {
		t.Errorf("huge grace: allowed = %v, want a saturated maximum", got)
	}
}

// TestReadCappedHugeHint: a hint of MaxInt64 with an equal limit must not
// overflow the first buffer size.
func TestReadCappedHugeHint(t *testing.T) {
	t.Parallel()
	r := &endlessReader{end: 100}
	b, err := readCapped(context.Background(), r, math.MaxInt64, math.MaxInt64, nil)
	if err != nil || len(b) != 100 {
		t.Fatalf("readCapped = %d bytes, %v; want 100 bytes", len(b), err)
	}
}

// TestHugeCallTimeout: a timeout near the largest duration must not
// overflow when other durations are added to it.
func TestHugeCallTimeout(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/", WithTimeouts(time.Hour, 2562047*time.Hour, 0, 0))
	got, err := f.ReadFile("hello.txt")
	if err != nil || string(got) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	c := &core{opts: Options{CallTimeout: 2562047 * time.Hour, MaxReadFile: 1 << 30}}
	if d := c.wholeFileTimeout(1<<30, true); d <= 0 { // 1 GiB at 4 KiB/s is 73 hours
		t.Errorf("wholeFileTimeout overflowed: %v", d)
	}
}
