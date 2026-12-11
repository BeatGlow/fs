package dcerpc

import (
	"context"
	"fmt"
)

// MaxStub bounds the reassembled stub data of one response, in bytes.
const MaxStub = 4 << 20

// maxFragments bounds the fragments of one response. A server that sends
// many tiny fragments stays under [MaxStub] but holds the call until its
// timeout; every fragment of a real answer carries a good share of the
// negotiated fragment size.
const maxFragments = 4096

// Call runs operation opnum with the NDR-encoded input stub and returns
// the output stub, reassembled from its response fragments (C706 section
// 12.6.2). A fault PDU is returned as a [*FaultError].
//
// The input must fit in one fragment: a named pipe carries only one
// write per transceive, and the calls this module makes are small.
func (c *Client) Call(ctx context.Context, opnum uint16, stub []byte) ([]byte, error) {
	id := c.callID
	c.callID++
	b := appendHeader(nil, ptypeRequest, pfcFirstFrag|pfcLastFrag, id)
	b = le.AppendUint32(b, uint32(len(stub))) //nolint:gosec // bounded by maxXmit below
	b = le.AppendUint16(b, contextID)
	b = le.AppendUint16(b, opnum)
	b = append(b, stub...)
	if len(b) > c.maxXmit {
		return nil, fmt.Errorf("dcerpc: request of %d bytes exceeds the %d-byte fragment size", len(b), c.maxXmit)
	}
	b, err := finish(b)
	if err != nil {
		return nil, err
	}
	if len(c.pending) != 0 {
		return nil, fmt.Errorf("%w: %d unread bytes before a call", ErrProtocol, len(c.pending))
	}
	in, err := c.t.Transceive(ctx, b)
	if err != nil {
		return nil, err
	}
	c.pending = in

	var out []byte
	for n, first := 0, true; ; n, first = n+1, false {
		if n >= maxFragments {
			return nil, fmt.Errorf("%w: response of more than %d fragments", ErrProtocol, maxFragments)
		}
		pdu, h, err := c.next(ctx, c.maxRecv)
		if err != nil {
			return nil, err
		}
		if h.callID != id {
			return nil, fmt.Errorf("%w: answer for call %d during call %d", ErrProtocol, h.callID, id)
		}
		if first != (h.flags&pfcFirstFrag != 0) {
			return nil, fmt.Errorf("%w: PFC_FIRST_FRAG %v on fragment after first %v", ErrProtocol, !first, first)
		}
		switch h.ptype {
		case ptypeResponse:
		case ptypeFault:
			if len(pdu) < faultHeaderSize {
				return nil, fmt.Errorf("%w: %d-byte fault", ErrProtocol, len(pdu))
			}
			return nil, &FaultError{Status: le.Uint32(pdu[24:])}
		default:
			return nil, fmt.Errorf("%w: PDU type %d in answer to a request", ErrProtocol, h.ptype)
		}
		if len(pdu) < responseHeaderSize {
			return nil, fmt.Errorf("%w: %d-byte response", ErrProtocol, len(pdu))
		}
		if ctx := le.Uint16(pdu[20:]); ctx != contextID {
			return nil, fmt.Errorf("%w: response for context %d", ErrProtocol, ctx)
		}
		if first {
			// alloc_hint is only a hint, and comes from the server:
			// trust it no further than one fragment's worth of slack.
			// The minimum is taken in uint64, so a hint above
			// math.MaxInt32 cannot turn negative where int has 32 bits.
			hint := min(uint64(le.Uint32(pdu[16:])), MaxStub, uint64(16*c.maxRecv)) //nolint:gosec // maxRecv is a small positive fragment size
			out = make([]byte, 0, int(hint))                                        //nolint:gosec // at most MaxStub
		}
		if len(out)+len(pdu)-responseHeaderSize > MaxStub {
			return nil, fmt.Errorf("%w: response stub over %d bytes", ErrProtocol, MaxStub)
		}
		last := h.flags&pfcLastFrag != 0
		if !last && len(pdu) == responseHeaderSize {
			// An empty fragment that is not the last one makes no progress.
			return nil, fmt.Errorf("%w: empty response fragment", ErrProtocol)
		}
		out = append(out, pdu[responseHeaderSize:]...)
		if last {
			if len(c.pending) != 0 {
				return nil, fmt.Errorf("%w: %d bytes after the last fragment", ErrProtocol, len(c.pending))
			}
			return out, nil
		}
	}
}
