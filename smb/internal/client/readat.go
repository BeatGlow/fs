package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"

	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// ReadAt reads len(p) bytes from h at offset off. It splits the range into
// READs of at most [Client.ReadChunk] bytes and keeps up to Config.Pipeline
// of them in flight, so the round trip is paid once per window instead of
// once per chunk.
//
// It follows io.ReaderAt: n < len(p) comes with a non-nil error, and
// io.EOF says the file ended at off+n. A READ answered with fewer bytes
// than asked marks the end of the file. When the server has granted too
// few credits for a full chunk, the chunk is read 64 KiB at a time.
func (c *Client) ReadAt(ctx context.Context, h *Handle, p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("smb: negative offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	chunk := c.chunk
	nseg := (len(p) + chunk - 1) / chunk
	segs := make([]segment, nseg)
	if nseg == 1 {
		c.readSegment(ctx, h.ID, p, off, &segs[0])
		return finish(segs, p, chunk)
	}

	ictx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		next   atomic.Int64
		eofAt  atomic.Int64 // smallest offset known to be at or past the end
		failMu sync.Mutex
		fail   error
		wg     sync.WaitGroup
	)
	eofAt.Store(math.MaxInt64)
	for range min(nseg, c.pipeline) {
		wg.Go(func() {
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
				c.readSegment(ictx, h.ID, p[lo:hi], start, &segs[i])
				switch err := segs[i].err; {
				case segs[i].filled < hi-lo && (err == nil || errors.Is(err, io.EOF)):
					lower(&eofAt, start+int64(segs[i].filled))
				case err != nil:
					failMu.Lock()
					if fail == nil && (ictx.Err() == nil || ctx.Err() != nil) {
						fail = err
					}
					failMu.Unlock()
					cancel()
				}
			}
		})
	}
	wg.Wait()
	n, err := finish(segs, p, chunk)
	if fail != nil && err != nil && !errors.Is(err, io.EOF) {
		err = fail
	}
	return n, err
}

// lower sets v to x if x is smaller.
func lower(v *atomic.Int64, x int64) {
	for {
		cur := v.Load()
		if x >= cur || v.CompareAndSwap(cur, x) {
			return
		}
	}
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

// readSegment fills buf from offset start with one READ, or with 64 KiB
// READs one after another when the server grants too few credits for a
// large one. A short answer ends the segment: it marks the end of the file.
func (c *Client) readSegment(ctx context.Context, id wire.FileID, buf []byte, start int64, seg *segment) {
	got, err := c.read(ctx, id, buf, start)
	if !errors.Is(err, session.ErrNoCredits) || len(buf) <= singleCredit {
		seg.filled, seg.err = got, err
		return
	}
	for seg.filled < len(buf) {
		want := min(len(buf)-seg.filled, singleCredit)
		got, err := c.read(ctx, id, buf[seg.filled:seg.filled+want], start+int64(seg.filled))
		seg.filled += got
		if err != nil || got < want {
			seg.err = err
			return
		}
	}
}

// read sends one READ for len(p) bytes at off.
func (c *Client) read(ctx context.Context, id wire.FileID, p []byte, off int64) (int, error) {
	r := &wire.ReadRequest{FileID: id, Offset: uint64(off), Length: uint32(len(p))} //nolint:gosec // off >= 0, len <= chunk
	req := c.tree.Request(wire.CmdRead, func(b []byte, base int) ([]byte, error) {
		return wire.AppendReadRequest(b, base, r)
	})
	req.Size = r.Length
	resps, err := c.tree.Compound(ctx, req)
	if err != nil {
		return 0, err
	}
	if resps[0].Header.Status == wire.StatusEndOfFile {
		return 0, io.EOF
	}
	if err := statusOf(wire.CmdRead, resps[0]); err != nil {
		return 0, err
	}
	data, err := wire.DecodeReadResponse(resps[0].Msg)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	if len(data) > len(p) {
		return 0, fmt.Errorf("%w: READ returned %d bytes for %d requested", session.ErrProtocol, len(data), len(p))
	}
	return copy(p, data), nil
}
