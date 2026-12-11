package nfs

import (
	"context"
	"sync"

	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// readAhead prefetches the chunks that follow a sequential read pattern. It
// is owned by one [File]: the prefetch goroutines run on a context that ends
// when the file or the file system closes, and stop waits for them.
//
// The first read of a file never triggers prefetching, so a small read at
// the start (an audio tag, a magic number) costs exactly one READ of the
// requested size. From the second consecutive read on, up to depth chunks
// of the server's read size are kept in flight, bounded by the file size.
type readAhead struct {
	of    proto.OpenFile
	depth int
	chunk int    // bytes per prefetched chunk
	size  uint64 // file size at open; nothing is fetched beyond it

	ctx    context.Context //nolint:containedctx // owned by the file, ends on Close
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	next    int64 // offset just after the previous read
	run     int   // consecutive sequential reads, including the current one
	queue   []*chunk
	stopped bool
}

type chunk struct {
	off  int64
	end  int64 // planned end, valid before the data arrives
	data []byte
	eof  bool
	err  error
	done chan struct{}
}

func (r *readAhead) init(c *core, of proto.OpenFile, size uint64) {
	r.of, r.size = of, size
	r.depth = c.opts.ReadAhead
	r.chunk = int(c.b.MaxRead())
	r.ctx, r.cancel = context.WithCancel(c.ctx)
}

// stop ends the prefetch goroutines and waits for them. It is idempotent.
func (r *readAhead) stop() {
	r.mu.Lock()
	r.stopped = true
	r.queue = nil
	r.mu.Unlock()
	r.cancel()
	r.wg.Wait()
}

// read reads len(p) bytes at off, from prefetched chunks where it can and
// from the server otherwise.
func (r *readAhead) read(ctx context.Context, p []byte, off int64) (int, bool, error) {
	if r.depth <= 0 || len(p) == 0 {
		return r.of.ReadAt(ctx, p, off)
	}
	r.mu.Lock()
	if off == r.next {
		r.run++
	} else {
		r.run, r.queue = 1, nil
	}
	r.next = off + int64(len(p))
	r.mu.Unlock()

	n := 0
	for n < len(p) {
		c := r.head(off + int64(n))
		if c == nil {
			break
		}
		select {
		case <-c.done:
		case <-ctx.Done():
			return n, false, ctx.Err()
		}
		if c.err != nil {
			r.reset()
			break
		}
		skip := int(off + int64(n) - c.off) //nolint:gosec // c.off <= pos < c.end, and a chunk is at most the read size
		if skip < 0 || skip >= len(c.data) {
			// The chunk is shorter than planned (the file shrank, or the size
			// was wrong), so it does not reach pos. Drop the read-ahead and
			// let a direct read find out what is there.
			r.reset()
			break
		}
		k := copy(p[n:], c.data[skip:])
		n += k
		if skip+k < len(c.data) {
			break // p is full
		}
		r.pop(c)
		if c.eof {
			return n, true, nil
		}
	}
	var eof bool
	if n < len(p) {
		m, e, err := r.of.ReadAt(ctx, p[n:], off+int64(n))
		n, eof = n+m, e
		if err != nil {
			return n, false, err
		}
	}
	if !eof {
		r.topUp(off + int64(n))
	}
	return n, eof, nil
}

// head returns the first queued chunk that covers pos, discarding chunks
// before it. A queue that does not reach pos is dropped.
func (r *readAhead) head(pos int64) *chunk {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.queue) > 0 && r.queue[0].end <= pos {
		r.queue = r.queue[1:]
	}
	if len(r.queue) == 0 || r.queue[0].off > pos {
		r.queue = nil
		return nil
	}
	return r.queue[0]
}

func (r *readAhead) pop(c *chunk) {
	r.mu.Lock()
	if len(r.queue) > 0 && r.queue[0] == c {
		r.queue = r.queue[1:]
	}
	r.mu.Unlock()
}

func (r *readAhead) reset() {
	r.mu.Lock()
	r.queue = nil
	r.mu.Unlock()
}

// topUp starts chunks after pos until depth are queued or the file ends.
func (r *readAhead) topUp(pos int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.run < 2 {
		return
	}
	next := pos
	if n := len(r.queue); n > 0 {
		next = max(next, r.queue[n-1].end)
	}
	for len(r.queue) < r.depth && uint64(next) < r.size { //nolint:gosec // next >= 0
		size := int(min(uint64(r.chunk), r.size-uint64(next))) //nolint:gosec // next >= 0
		c := &chunk{off: next, end: next + int64(size), done: make(chan struct{})}
		r.queue = append(r.queue, c)
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer close(c.done)
			buf := make([]byte, size)
			n, eof, err := r.of.ReadAt(r.ctx, buf, c.off)
			c.data, c.eof, c.err = buf[:n], eof, err
			if err == nil && n < size && !eof {
				c.err = context.Canceled // short without eof: let a direct read sort it out
			}
		}()
		next = c.end
	}
}
