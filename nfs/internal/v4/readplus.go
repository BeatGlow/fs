package v4

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// readPlus reads with READ_PLUS and expands holes into zeros. ok is false
// when the server does not support the operation; the caller then reads
// with READ, and the client remembers not to try again.
func (c *Client) readPlus(ctx context.Context, h []byte, st nfs4.Stateid4, off uint64, n uint32) (data []byte, eof, ok bool, err error) {
	res, err := c.do(ctx, new(nfs4.Compound).PutFH(h).ReadPlus(st, off, n))
	if err != nil {
		return nil, false, true, err
	}
	rp, err := res.ReadPlus(1)
	if err != nil {
		var oe *nfs4.OpError
		if errors.As(err, &oe) && oe.Status == nfs4.NFS4ERR_NOTSUPP {
			c.noReadPlus.Store(true)
			return nil, false, false, nil
		}
		return nil, false, true, c.statusError(err, "")
	}
	data, err = expandReadPlus(rp, off, n)
	if err != nil {
		return nil, false, true, err
	}
	return data, rp.Eof, true, nil
}

// expandReadPlus turns the segments of a READ_PLUS reply into the bytes of
// [off, off+len). The segments must be contiguous from off and must not
// exceed n bytes together, except that a hole may be longer than the
// request, in which case it is cut at n: the zeros it stands for are
// produced only as far as the caller asked.
func expandReadPlus(rp *nfs4.ReadPlusRes4, off uint64, n uint32) ([]byte, error) {
	var out []byte
	for i, seg := range rp.Contents {
		pos := off + uint64(len(out))
		room := uint64(n) - uint64(len(out))
		switch seg.Content {
		case nfs4.NFS4_CONTENT_DATA:
			if seg.Data == nil {
				return nil, fmt.Errorf("v4: read_plus segment %d: data segment without data", i)
			}
			if len(seg.Data.Data) == 0 {
				continue // carries nothing, so its offset cannot misplace anything
			}
			if uint64(seg.Data.Offset) != pos {
				return nil, fmt.Errorf("v4: read_plus segment %d at offset %d, want %d", i, seg.Data.Offset, pos)
			}
			if uint64(len(seg.Data.Data)) > room {
				return nil, fmt.Errorf("v4: read_plus returned %d bytes beyond the %d asked for", uint64(len(seg.Data.Data))-room, n)
			}
			if len(out) == 0 && i == len(rp.Contents)-1 {
				// The usual reply is one data segment. Return it as it is
				// instead of copying up to a READ-size buffer. The slice is
				// the decoder's; nothing else uses it.
				return seg.Data.Data, nil
			}
			out = append(out, seg.Data.Data...)
		case nfs4.NFS4_CONTENT_HOLE:
			if seg.Hole == nil {
				return nil, fmt.Errorf("v4: read_plus segment %d: hole segment without hole", i)
			}
			if seg.Hole.Length == 0 {
				continue
			}
			if uint64(seg.Hole.Offset) != pos {
				return nil, fmt.Errorf("v4: read_plus segment %d at offset %d, want %d", i, seg.Hole.Offset, pos)
			}
			l := int(min(uint64(seg.Hole.Length), room)) //nolint:gosec // room <= n, a uint32
			out = slices.Grow(out, l)
			z := len(out)
			out = out[:z+l]
			clear(out[z:])
		default:
			return nil, fmt.Errorf("v4: read_plus segment %d: unknown content type %d", i, seg.Content)
		}
	}
	return out, nil
}
