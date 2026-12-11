package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
)

// ReadAt reads len(p) bytes from the file at offset off. It splits the range
// into chunks of at most [Client.MaxRead] bytes and keeps up to
// [Config.MaxInFlight] of them outstanding at once, so the round-trip time
// is paid once per window instead of once per chunk. A reply shorter than
// asked is not an error: the missing tail of that chunk is requested again.
//
// It follows [io.ReaderAt]: n < len(p) comes with a non-nil error, and
// [io.EOF] says the file ended at off+n. Bytes after the first gap are never
// counted in n.
func (c *Client) ReadAt(ctx context.Context, h Handle, p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("sftp readat: negative offset %d", off)
	}
	if len(p) == 0 {
		return 0, nil
	}
	chunk := c.MaxRead()
	nseg := (len(p) + chunk - 1) / chunk
	segs := make([]segment, nseg)
	if nseg == 1 {
		c.readSegment(ctx, h, p, off, &segs[0], nil)
		return finish(segs, p, chunk)
	}

	ictx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		next   atomic.Int64
		eofAt  atomic.Int64 // smallest offset known to be at or past EOF
		failMu sync.Mutex
		fail   error
		wg     sync.WaitGroup
	)
	eofAt.Store(math.MaxInt64)
	workers := min(nseg, c.cfg.MaxInFlight)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= nseg {
					return
				}
				lo := i * chunk
				hi := min(lo+chunk, len(p))
				start := off + int64(lo)
				if start >= eofAt.Load() {
					segs[i].err = io.EOF
					continue
				}
				c.readSegment(ictx, h, p[lo:hi], start, &segs[i], &eofAt)
				if err := segs[i].err; err != nil && !errors.Is(err, io.EOF) {
					failMu.Lock()
					if fail == nil && (ictx.Err() == nil || ctx.Err() != nil) {
						fail = err
					}
					failMu.Unlock()
					cancel()
				}
			}
		}()
	}
	wg.Wait()
	n, err := finish(segs, p, chunk)
	if fail != nil && err != nil && !errors.Is(err, io.EOF) {
		err = fail
	}
	return n, err
}

type segment struct {
	filled int
	err    error
}

// finish returns the contiguous byte count and the error of the first
// incomplete segment.
func finish(segs []segment, p []byte, chunk int) (int, error) {
	n := 0
	for i, s := range segs {
		want := min(chunk, len(p)-i*chunk)
		n += s.filled
		if s.filled < want {
			if s.err == nil || errors.Is(s.err, io.EOF) {
				return n, io.EOF
			}
			return n, s.err
		}
	}
	return n, nil
}

// readSegment fills buf from offset start, asking again after short replies.
func (c *Client) readSegment(ctx context.Context, h Handle, buf []byte, start int64, seg *segment, eofAt *atomic.Int64) {
	empty := 0
	for seg.filled < len(buf) {
		at := start + int64(seg.filled)
		data, err := c.Read(ctx, h, uint64(at), len(buf)-seg.filled) //nolint:gosec // at >= 0
		if err != nil {
			seg.err = err
			if errors.Is(err, io.EOF) && eofAt != nil {
				for {
					cur := eofAt.Load()
					if at >= cur || eofAt.CompareAndSwap(cur, at) {
						break
					}
				}
			}
			return
		}
		if len(data) == 0 {
			if empty++; empty >= maxEmpty {
				seg.err = fmt.Errorf("%w: %d empty reads at offset %d", ErrNoProgress, empty, at)
				return
			}
			continue
		}
		empty = 0
		seg.filled += copy(buf[seg.filled:], data)
	}
}
