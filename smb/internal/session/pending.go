package session

import "context"

// Pending is a request that has been sent and not yet answered. It lets a
// caller do something between sending a request and waiting for its
// response, and wait without the CallTimeout of [Conn.Compound] for a
// request marked [Request.LongPoll].
type Pending struct {
	c  *Conn
	fl *flight
}

// Start sends req, which must be on this tree, and returns without waiting
// for the response. Call [Pending.Wait] or [Pending.Cancel] exactly once.
func (t *Tree) Start(ctx context.Context, req *Request) (*Pending, error) {
	fl, err := t.sess.conn.start(ctx, []*Request{req}, false)
	if err != nil {
		return nil, err
	}
	return &Pending{c: t.sess.conn, fl: fl}, nil
}

// Wait waits for the response. A response with an error status is returned
// as is, not as an error. When ctx ends, the request is cancelled (MS-SMB2
// section 3.2.4.24) and Wait returns ctx.Err().
func (p *Pending) Wait(ctx context.Context) (*Response, error) {
	defer p.fl.release()
	resps, err := p.c.wait(ctx, p.fl.calls, p.fl.mids)
	if err != nil {
		return nil, err
	}
	return resps[0], nil
}

// Cancel cancels the request if it is still unanswered. The response, if
// one still comes, is dropped.
func (p *Pending) Cancel() {
	defer p.fl.release()
	p.c.giveUp(p.fl.calls, p.fl.mids, make([]*Response, len(p.fl.calls)), 0, true)
}
