package nfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// bigFake serves a 100-byte file "big" in 10-byte reads.
func bigFake() (*fakeBackend, string) {
	f := newFake()
	f.maxRead = 10
	data := strings.Repeat("0123456789", 10)
	f.nodes["big"] = fnode{typ: proto.TypeRegular, data: data}
	return f, data
}

func (f *fakeBackend) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

func TestSmallReadIsOneSmallRead(t *testing.T) {
	t.Parallel()
	f, data := bigFake()
	fsys := mount(t, f)
	file, err := fsys.Open("big")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close() //nolint:errcheck // test
	p := make([]byte, 4)
	if n, err := file.(io.ReaderAt).ReadAt(p, 0); err != nil || string(p[:n]) != data[:4] {
		t.Fatalf("ReadAt = %q, %v", p[:n], err)
	}
	if got := f.readCount(); got != 1 {
		t.Errorf("a 4-byte read issued %d READs, want 1", got)
	}
}

func TestReadAheadSequential(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, data := bigFake()
		fsys := mount(t, f) // default ReadAhead: 2
		file, err := fsys.Open("big")
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 10)
		read := func() string {
			n, err := file.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			return string(buf[:n])
		}
		var got strings.Builder
		got.WriteString(read())
		synctest.Wait()
		if c := f.readCount(); c != 1 {
			t.Errorf("after the first read: %d READs, want 1 (no prefetch yet)", c)
		}
		got.WriteString(read())
		synctest.Wait()
		if c := f.readCount(); c != 4 {
			t.Errorf("after the second read: %d READs, want 4 (2 direct + 2 prefetched)", c)
		}
		for range 8 {
			got.WriteString(read())
		}
		if got.String() != data {
			t.Errorf("content mismatch: %q", got.String())
		}
		synctest.Wait()
		if c := f.readCount(); c != 10 {
			t.Errorf("whole file took %d READs, want 10", c)
		}
		if n, err := file.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
			t.Errorf("Read at end = %d, %v", n, err)
		}
		_ = file.Close()
	})
}

func TestReadAheadDisabled(t *testing.T) {
	t.Parallel()
	f, data := bigFake()
	fsys, err := dialOptions(t.Context(), "h", "/export", &Options{ReadAhead: -1, dialBackend: dialFake(f, "4.0")})
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close() //nolint:errcheck // test
	file, _ := fsys.Open("big")
	defer file.Close() //nolint:errcheck // test
	got, err := io.ReadAll(io.LimitReader(file, 100))
	if err != nil || string(got) != data {
		t.Fatalf("ReadAll = %q, %v", got, err)
	}
	if c := f.readCount(); c != 10 && c != 11 {
		t.Errorf("READs = %d, want exactly the 10 chunks (plus at most one at EOF)", c)
	}
}

func TestReadAheadSkipsRandomAccess(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, data := bigFake()
		fsys := mount(t, f)
		file, _ := fsys.Open("big")
		ra := file.(io.ReaderAt)
		for _, off := range []int64{50, 10, 70, 30, 90} {
			p := make([]byte, 5)
			if n, err := ra.ReadAt(p, off); err != nil || string(p[:n]) != data[off:off+5] {
				t.Fatalf("ReadAt(%d) = %q, %v", off, p[:n], err)
			}
		}
		synctest.Wait()
		if c := f.readCount(); c != 5 {
			t.Errorf("5 random reads issued %d READs", c)
		}
		_ = file.Close()
	})
}

func TestReadAheadSeekRestartsPattern(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, data := bigFake()
		fsys := mount(t, f)
		file, _ := fsys.Open("big")
		buf := make([]byte, 10)
		for range 3 {
			_, _ = file.Read(buf)
		}
		if _, err := file.(io.Seeker).Seek(70, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		n, err := file.Read(buf)
		if err != nil || string(buf[:n]) != data[70:80] {
			t.Errorf("Read after Seek = %q, %v", buf[:n], err)
		}
		synctest.Wait()
		_ = file.Close()
	})
}

func TestReadAheadUnalignedAndLargeReads(t *testing.T) {
	t.Parallel()
	f, data := bigFake()
	fsys := mount(t, f)
	file, _ := fsys.Open("big")
	defer file.Close() //nolint:errcheck // test
	var got bytes.Buffer
	sizes := []int{3, 7, 13, 1, 25, 4, 30, 100}
	for _, s := range sizes {
		p := make([]byte, s)
		n, err := file.Read(p)
		got.Write(p[:n])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !strings.HasPrefix(data, got.String()) || got.Len() != 100 {
		t.Errorf("read %d bytes, mismatch or short: %q", got.Len(), got.String())
	}
}

func TestReadAheadErrorFallsBackToDirectRead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := bigFake()
		fsys := mount(t, f)
		file, _ := fsys.Open("big")
		buf := make([]byte, 10)
		_, _ = file.Read(buf)
		_, _ = file.Read(buf) // schedules prefetch
		synctest.Wait()
		f.mu.Lock()
		f.failRead = &proto.StatusError{Version: "4.0", Op: "READ", Status: proto.StatusAccess}
		f.mu.Unlock()
		_, _ = file.Read(buf) // consumes the first prefetched chunk
		_, err := file.Read(buf)
		_, err2 := file.Read(buf)
		if err == nil && err2 == nil {
			t.Error("a failing server went unnoticed")
		}
		_ = file.Close()
	})
}

func TestReadContextCancelMidRead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := bigFake()
		fsys := mount(t, f)
		file, err := fsys.OpenContext(t.Context(), "big")
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.readGate = make(chan struct{})
		f.mu.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 1)
		go func() {
			_, err := file.ReadContext(ctx, make([]byte, 50))
			errc <- err
		}()
		synctest.Wait()
		cancel()
		err = <-errc
		var pe *gofs.PathError
		if !errors.Is(err, context.Canceled) || !errors.As(err, &pe) {
			t.Errorf("error = %v, want PathError wrapping Canceled", err)
		}
		// The file stays usable.
		f.mu.Lock()
		f.readGate = nil
		f.mu.Unlock()
		if n, err := file.ReadContext(t.Context(), make([]byte, 5)); err != nil || n != 5 {
			t.Errorf("Read after cancel = %d, %v", n, err)
		}
		_ = file.Close()
	})
}

func TestCloseStopsPrefetch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := bigFake()
		fsys := mount(t, f)
		file, _ := fsys.Open("big")
		buf := make([]byte, 10)
		_, _ = file.Read(buf)
		_, _ = file.Read(buf) // schedules the prefetches; they have not run yet
		f.mu.Lock()
		f.readGate = make(chan struct{}) // they block here
		f.mu.Unlock()
		synctest.Wait()
		_ = file.Close() // must cancel and join them; the bubble fails on leaks
	})
}

func TestPreferredReadSize(t *testing.T) {
	t.Parallel()
	f, _ := bigFake()
	fsys := mount(t, f)
	file, _ := fsys.Open("big")
	defer file.Close() //nolint:errcheck // test
	if got := fs.NewReader(t.Context(), file.(fs.File)); got == nil {
		t.Fatal("NewReader returned nil")
	}
	if p := file.(interface{ PreferredReadSize() int }).PreferredReadSize(); p != 10 {
		t.Errorf("PreferredReadSize = %d, want 10", p)
	}
}

func TestOptionsReadAhead(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		in, want int
		bad      bool
	}{{0, 2, false}, {5, 5, false}, {-1, 0, false}, {65, 0, true}} {
		o, err := (&Options{ReadAhead: tt.in}).resolved()
		if tt.bad != (err != nil) || !tt.bad && o.ReadAhead != tt.want {
			t.Errorf("ReadAhead %d resolved to %d, %v", tt.in, o.ReadAhead, err)
		}
	}
}

func TestReadDirRestartsOnStaleCookie(t *testing.T) {
	t.Parallel()
	stale := &proto.StatusError{Version: "4.0", Op: "READDIR", Status: proto.StatusNotSame}
	tests := []struct {
		name    string
		fail    func(call int) error
		chunk   int
		wantErr bool
	}{
		{"once, whole listing", func(c int) error { return failOn(c, stale, 2) }, -1, false},
		{"once, streamed", func(c int) error { return failOn(c, stale, 2) }, 1, false},
		{"bad cookie", func(c int) error {
			return failOn(c, &proto.StatusError{Version: "4.0", Op: "READDIR", Status: proto.StatusBadCookie}, 2)
		}, -1, false},
		{"always", func(c int) error { return failOn(c, stale, 2, 3, 4, 5, 6, 7, 8, 9) }, -1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake()
			f.pageSize = 2
			sd := &staleDir{fakeBackend: f, fail: tt.fail}
			fsys := mount(t, f)
			fsys.c.b = sd
			d, err := fsys.Open("dir")
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close() //nolint:errcheck // test
			var names []string
			for {
				ents, err := d.(gofs.ReadDirFile).ReadDir(tt.chunk)
				for _, e := range ents {
					names = append(names, e.Name())
				}
				if tt.chunk < 0 || err != nil {
					if tt.wantErr {
						if !errors.Is(err, nil) && err != nil {
							return
						}
						t.Fatal("no error after the restart budget")
					}
					if err != nil && !errors.Is(err, io.EOF) {
						t.Fatal(err)
					}
					break
				}
			}
			seen := map[string]bool{}
			for _, n := range names {
				if seen[n] {
					t.Errorf("%q listed twice", n)
				}
				seen[n] = true
			}
			if len(names) != 5 {
				t.Errorf("listed %v, want 5 names", names)
			}
		})
	}
}

func failOn(call int, err error, on ...int) error {
	for _, c := range on {
		if call == c {
			return err
		}
	}
	return nil
}

func TestSeekDropsPrefetch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := bigFake()
		fsys := mount(t, f)
		file, _ := fsys.Open("big")
		buf := make([]byte, 10)
		_, _ = file.Read(buf)
		_, _ = file.Read(buf)
		synctest.Wait()
		rf := file.(*File)
		if len(rf.ra.queue) == 0 {
			t.Fatal("no chunks queued")
		}
		if _, err := file.(io.Seeker).Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		if len(rf.ra.queue) != 0 {
			t.Error("Seek kept the prefetched chunks")
		}
		_ = file.Close()
	})
}
