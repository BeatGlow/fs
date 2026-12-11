package ftp

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"
)

// pacedFS serves the file "f" through a reader that sends fast bytes at
// once and then at most chunk bytes every delay.
type pacedFS struct {
	fstest.MapFS
	fast, chunk int
	delay       time.Duration
}

func (p pacedFS) Open(name string) (gofs.File, error) {
	f, err := p.MapFS.Open(name)
	if err != nil || name != "f" {
		return f, err
	}
	return &pacedFile{File: f, p: p}, nil
}

type pacedFile struct {
	gofs.File
	p    pacedFS
	sent int
}

func (f *pacedFile) Read(b []byte) (int, error) {
	if f.sent >= f.p.fast {
		time.Sleep(f.p.delay)
		b = b[:min(len(b), f.p.chunk)]
	} else {
		b = b[:min(len(b), f.p.fast-f.sent)]
	}
	n, err := f.File.Read(b)
	f.sent += n
	return n, err
}

// TestStreamFloorBanksNoCredit: a server that sends a few MiB at once and
// then a byte just under each DataTimeout must not live off the credit of
// the fast part (3 MiB is 768 s at 4 KiB/s). The stream is cut within about
// CallTimeout of the slowdown.
func TestStreamFloorBanksNoCredit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const fast = 3 << 20
		data := content(34, fast+4096)
		root := pacedFS{
			MapFS: fstest.MapFS{"f": {Data: data, Mode: 0o644, ModTime: modTime}},
			fast:  fast, chunk: 1, delay: 900 * time.Millisecond,
		}
		srv, dial := memStart(t, root, nil)
		f := memDial(t, srv, dial, "/", WithTimeouts(0, 500*time.Millisecond, time.Second, -1),
			WithIdle(0, 0, 24*time.Hour), WithReads(0, -1))
		file, err := f.Open("f")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		buf := make([]byte, 32<<10)
		got := 0
		var slowFrom time.Time // when the slow part began
		for {
			n, err := file.Read(buf)
			got += n
			if got >= fast && slowFrom.IsZero() {
				slowFrom = time.Now()
			}
			if err != nil {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("Read after %d bytes: %v, want a deadline error", got, err)
				}
				break
			}
			if !slowFrom.IsZero() && time.Since(slowFrom) > 2*time.Minute {
				t.Fatalf("still reading %v after the slowdown (%d bytes)", time.Since(slowFrom), got)
			}
		}
		if slowFrom.IsZero() {
			t.Fatalf("cut after %d bytes, before the fast part ended", got)
		}
		if d := time.Since(slowFrom); d > 5*time.Second {
			t.Errorf("cut %v after the slowdown, want within a few seconds", d)
		}
	})
}

// TestStreamFloorSteadyRate: a stream at 8 KiB/s, twice the floor, is not
// cut, even with the caller pausing between reads.
func TestStreamFloorSteadyRate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		data := content(35, 32<<10)
		root := pacedFS{
			MapFS: fstest.MapFS{"f": {Data: data, Mode: 0o644, ModTime: modTime}},
			chunk: 4096, delay: 500 * time.Millisecond,
		}
		srv, dial := memStart(t, root, nil)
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
