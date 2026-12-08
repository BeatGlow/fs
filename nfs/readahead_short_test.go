package nfs

import (
	"bytes"
	"context"
	"sync"
	"testing"
)

// bytesFile is an immutable proto.OpenFile over data.
type bytesFile struct{ data []byte }

func (b bytesFile) ReadAt(_ context.Context, p []byte, off int64) (int, bool, error) {
	if off >= int64(len(b.data)) {
		return 0, true, nil
	}
	n := copy(p, b.data[off:])
	return n, off+int64(n) >= int64(len(b.data)), nil
}

func (bytesFile) Close(context.Context) error { return nil }

func newTestReadAhead(t *testing.T, of bytesFile, size uint64, chunk int) *readAhead {
	t.Helper()
	r := &readAhead{of: of, depth: 2, chunk: chunk, size: size}
	r.ctx, r.cancel = context.WithCancel(t.Context())
	t.Cleanup(r.stop)
	return r
}

// TestReadAheadShortChunk covers H2: a queued chunk that is shorter than
// planned must not make read slice beyond the chunk's data.
func TestReadAheadShortChunk(t *testing.T) {
	t.Parallel()
	data := bytes.Repeat([]byte("0123456789"), 4)[:37]
	r := newTestReadAhead(t, bytesFile{data}, 100, 10)
	// A chunk planned for [30,40) that only got 2 bytes and EOF, as after the
	// file shrank. A read that continues at 35 lands inside it.
	done := make(chan struct{})
	close(done)
	r.queue = []*chunk{{off: 30, end: 40, data: data[30:32], eof: true, done: done}}
	r.next, r.run = 35, 1

	p := make([]byte, 10)
	n, eof, err := r.read(t.Context(), p, 35)
	if err != nil {
		t.Fatalf("read(35) error: %v", err)
	}
	if got, want := string(p[:n]), string(data[35:]); got != want || !eof {
		t.Errorf("read(35) = %q, eof %v; want %q, eof true", got, eof, want)
	}
}

// TestReadAheadSizeLiesConcurrent reads a file whose declared size is
// larger than its data from several goroutines. Run with -race.
func TestReadAheadSizeLiesConcurrent(t *testing.T) {
	t.Parallel()
	data := bytes.Repeat([]byte("abcdefghij"), 30) // 300 bytes
	r := newTestReadAhead(t, bytesFile{data}, 1000, 16)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			p := make([]byte, 7+g)
			for off := int64(0); off < 340; off += int64(len(p)) {
				n, _, err := r.read(t.Context(), p, off)
				if err != nil {
					t.Errorf("read(%d) error: %v", off, err)
					return
				}
				want := data[min(off, int64(len(data))):]
				want = want[:min(len(want), len(p))]
				if !bytes.Equal(p[:n], want) {
					t.Errorf("read(%d) = %q, want %q", off, p[:n], want)
					return
				}
			}
		})
	}
	wg.Wait()
}
