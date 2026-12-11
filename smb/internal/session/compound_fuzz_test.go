package session

import (
	"bytes"
	"net"
	"testing"

	"github.com/BeatGlow/fs/smb/internal/wire"
)

// compoundFrame builds a response frame of n ECHO responses chained with
// NextCommand, for message ids 0 to n-1.
func compoundFrame(n int) []byte {
	var b []byte
	for i := range n {
		start := len(b)
		h := wire.Header{Command: wire.CmdEcho, Flags: wire.FlagServerToRedir, MessageID: uint64(i), Credits: 1}
		if i > 0 {
			h.Flags |= wire.FlagRelatedOperations
		}
		b = wire.AppendHeader(b, &h)
		b = append(b, 4, 0, 0, 0)
		if i < n-1 {
			for len(b)%8 != 0 {
				b = append(b, 0)
			}
			le32(b[start+20:], uint32(len(b)-start)) //nolint:gosec // tiny
		}
	}
	return b
}

// FuzzCompound feeds response frames to the compound splitter with eight
// requests waiting. Whatever the frame, the reader must not panic, and
// every delivered response must be a piece of the frame that starts with
// a header.
func FuzzCompound(f *testing.F) {
	f.Add(compoundFrame(1))
	f.Add(compoundFrame(3))
	bad := compoundFrame(2)
	le32(bad[20:], 12)
	f.Add(bad)
	f.Fuzz(func(t *testing.T, frame []byte) {
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		c := NewConn(a, Config{})
		defer func() { _ = c.Close() }()
		calls := make([]*call, 8)
		c.mu.Lock()
		for i := range calls {
			calls[i] = &call{cmd: wire.CmdEcho, ch: make(chan callResult, 1)}
			c.pending[uint64(i)] = calls[i]
		}
		c.mu.Unlock()
		_ = c.handleFrame(frame)
		for _, cl := range calls {
			select {
			case r := <-cl.ch:
				if r.resp == nil {
					continue
				}
				if len(r.resp.Msg) < wire.HeaderSize || !bytes.Contains(frame, r.resp.Msg) {
					t.Fatalf("delivered %d-byte message that is not part of the frame", len(r.resp.Msg))
				}
			default:
			}
		}
	})
}
