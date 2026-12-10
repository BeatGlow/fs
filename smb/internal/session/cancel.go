package session

import (
	"context"
	"encoding/binary"
	"log/slog"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// cancelBodySize is the StructureSize of an SMB2 CANCEL request (MS-SMB2
// section 2.2.30).
const cancelBodySize = 4

// interim handles an interim response (MS-SMB2 section 3.2.5.1.5): it
// records the AsyncId for a later CANCEL and restarts the request's clock.
// Interim responses are not signed (section 3.2.5.1.3), so one in the
// clear for an encrypted request is ignored rather than trusted.
func (c *Conn) interim(r *Response) {
	h := &r.Header
	c.mu.Lock()
	cl := c.pending[h.MessageID]
	ok := cl != nil && !cl.abandoned && (r.Encrypted || !cl.encrypted)
	if ok {
		cl.asyncID = h.AsyncID
	}
	c.mu.Unlock()
	if !ok {
		c.log.Debug(context.Background(), "smb interim response dropped",
			slog.Uint64("mid", h.MessageID), slog.String("command", h.Command.String()))
		return
	}
	select {
	case cl.interim <- struct{}{}:
	default:
	}
}

// cancel sends an SMB2 CANCEL for the request with message id mid
// (section 3.2.4.24). It takes no message id and gets no response. The
// write runs in the background, so a caller whose context has ended
// returns at once; Close waits for it.
func (c *Conn) cancel(mid, asyncID uint64, cl *call) {
	h := wire.Header{
		Command:   wire.CmdCancel,
		MessageID: mid,
		SessionID: cl.sessionID,
		TreeID:    cl.treeID,
	}
	if asyncID != 0 {
		h.Flags |= wire.FlagAsyncCommand
		h.AsyncID = asyncID
	}
	if c.multiCredit.Load() {
		h.CreditCharge = 1
	}
	b := wire.AppendHeader(startFrame(nil), &h)
	b = binary.LittleEndian.AppendUint16(b, cancelBodySize)
	b = binary.LittleEndian.AppendUint16(b, 0) // Reserved
	msg := b[frameHeaderSize:]

	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	var err error
	if sc := c.crypts[cl.sessionID]; cl.encrypted && sc != nil {
		var sealed []byte
		if sealed, err = sc.c.Seal(startFrame(make([]byte, 0, len(b)+wire.TransformHeaderSize+16)), msg); err == nil {
			b = sealed
		}
	} else if sg := c.signers[cl.sessionID]; sg != nil {
		err = sg.sign(msg, true)
	}
	if err == nil {
		err = finishFrame(b)
	}
	if err != nil {
		c.mu.Unlock()
		c.log.Debug(context.Background(), "smb cancel not sent", slog.Any(logx.KeyErr, err))
		return
	}
	c.cancels.Add(1)
	c.mu.Unlock()
	go func() {
		defer c.cancels.Done()
		if err := c.write(context.Background(), b); err != nil {
			c.log.Debug(context.Background(), "smb cancel not sent", slog.Any(logx.KeyErr, err))
		}
	}()
}
