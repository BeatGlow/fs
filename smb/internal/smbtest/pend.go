package smbtest

import (
	"bytes"
	"time"
)

// Asynchronous processing ([MS-SMB2] 3.3.4.2) and SMB2 CANCEL (3.3.5.16).
// Options.Pend picks the requests that get an interim response; each one
// then waits in its own goroutine for its delay, a CANCEL or the end of the
// connection, whichever comes first.

// pendingReq is a request in Connection.AsyncCommandList.
type pendingReq struct {
	ctx    *reqCtx  // the request, with ctx.asyncID set
	signer *signer  // the key that verified the request, or nil if it was not signed
	tsess  *session // the transform session if the request arrived encrypted
	stop   chan struct{}
}

// pendable reports whether requests of this command may go asynchronous.
// NEGOTIATE never reaches handleFrame; SESSION_SETUP must stay synchronous
// for the preauthentication hash, CANCEL gets no response at all and
// CHANGE_NOTIFY always pends (see notify.go).
func pendable(cmd uint16) bool {
	return cmd != CommandSessionSetup && cmd != CommandCancel && cmd != CommandChangeNotify
}

// pendHook returns Options.Pend's verdict on r, or 0 without a hook.
func (s *Server) pendHook(r Request) time.Duration {
	if s.opts.Pend == nil {
		return 0
	}
	r.Raw = bytes.Clone(r.Raw)
	return s.opts.Pend(r)
}

// pend makes the request asynchronous: it gives it a fresh AsyncId, adds it
// to c.pending and starts the goroutine that completes it after d (never if
// d is negative). It returns the interim response of 3.3.4.2, which grants
// the request's credits, and the session that must encrypt it (3.3.4.1.4),
// or nil. The interim response is not signed, as 3.3.4.2 recommends. The
// caller holds c.mu and sends the interim response before releasing it, so
// the final response always comes second.
func (c *conn) pend(ctx *reqCtx, d time.Duration, sgn *signer, tsess *session) ([]byte, *session) {
	c.nextAsync++
	ctx.asyncID = c.nextAsync
	p := &pendingReq{ctx: ctx, signer: sgn, tsess: tsess, stop: make(chan struct{})}
	if c.pending == nil {
		c.pending = map[uint64]*pendingReq{}
	}
	c.pending[ctx.asyncID] = p

	h := ctx.h
	h.asyncID = ctx.asyncID
	out := responseHeader(ctx.msg, h, StatusPending, 0)
	le.PutUint16(out[14:], c.win.grant(c.s.opts.Credits, c.s.opts.MaxCredits))
	le.PutUint64(out[32:], ctx.asyncID)
	out = append(out, c.errorBody(result{})...) // ByteCount 0
	enc := c.encryptionFor(h.command, ctx.sessionID, ctx.treeID, tsess)

	c.s.wg.Go(func() { c.await(p, d) })
	return out, enc
}

// await waits for the pending request's delay, then completes it, unless a
// CANCEL or the end of the connection comes first. A negative d waits only
// for those two.
func (c *conn) await(p *pendingReq, d time.Duration) {
	var fire <-chan time.Time
	if d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		fire = t.C
	}
	select {
	case <-fire:
		c.complete(p)
	case <-p.stop:
	case <-c.done:
	}
}

// complete processes a pending request and sends its final response, unless
// it was cancelled or the connection ended meanwhile.
func (c *conn) complete(p *pendingReq) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended || c.pending[p.ctx.asyncID] != p {
		return
	}
	delete(c.pending, p.ctx.asyncID)
	res := c.dispatch(p.ctx)
	if res.hangup {
		_ = c.nc.Close()
		return
	}
	if !c.finish(p, res) {
		_ = c.nc.Close()
	}
}

// finish encodes, signs and sends the final async response of a request
// that has left c.pending, with the result res. The response is signed when
// the request was (3.3.4.1.1) and encrypted under the rules of 3.3.4.1.4,
// in which case it is not signed. It returns false if the write failed. The
// caller holds c.mu.
func (c *conn) finish(p *pendingReq, res result) bool {
	ctx := p.ctx
	msg := c.encode(ctx, res)
	enc := c.encryptionFor(ctx.h.command, ctx.sessionID, ctx.treeID, p.tsess)
	if p.signer != nil && enc == nil {
		p.signer.sign(msg)
	}
	return c.s.send(c.nc, msg, enc) == nil
}

// cancel applies 3.3.5.16 to the CANCEL request h of session sid. sigStatus
// is the outcome of the request's signature check (see checkSignature) and
// encrypted reports that it arrived in a TRANSFORM_HEADER. A CANCEL with the
// ASYNC flag names its target by AsyncId, any other by MessageId; the target
// must also belong to the same session. A found target is answered at once
// with STATUS_CANCELLED and its delayed completion is dropped. A signed
// CANCEL whose session does not verify (3.3.5.2.9) is ignored, and so is
// one with no target. cancel returns false only if the write of the
// cancelled response failed. The caller holds c.mu.
func (c *conn) cancel(h header, sid uint64, sigStatus uint32, encrypted bool) bool {
	if h.flags&flagSigned != 0 {
		sess := c.sessions[sid]
		if sigStatus != 0 || sess == nil || !sess.valid || sessionDenied(sess, encrypted) {
			return true
		}
	}
	var p *pendingReq
	if h.flags&flagAsyncCommand != 0 {
		p = c.pending[h.asyncID]
	} else {
		for _, q := range c.pending {
			if q.ctx.h.messageID == h.messageID {
				p = q
				break
			}
		}
	}
	if p == nil || p.ctx.sessionID != sid {
		return true
	}
	delete(c.pending, p.ctx.asyncID)
	close(p.stop)
	return c.finish(p, fail(StatusCancelled))
}

// end marks the connection as over and drops its pending requests. Their
// goroutines return once done is closed.
func (c *conn) end() {
	c.mu.Lock()
	c.ended = true
	clear(c.pending)
	c.mu.Unlock()
	close(c.done)
}
