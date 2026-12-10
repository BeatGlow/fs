package dcerpc

import (
	"context"
	"errors"
	"fmt"
)

const (
	// maxFrag is the fragment size the client offers to send and receive.
	// Servers lower it in the bind_ack.
	maxFrag = 16384

	// minFrag is the smallest fragment size accepted from a bind_ack:
	// MustRecvFragSize (C706 Appendix K).
	minFrag = 1432

	// contextID is the one presentation context the client binds.
	contextID = 0
)

// Transport carries PDUs to the server and back. Over SMB it is a named
// pipe: Transceive writes one PDU and returns the start of the answer,
// Read returns the bytes that follow (MS-RPCE section 2.1.1.2).
type Transport interface {
	// Transceive sends pdu and returns the first bytes the server
	// answers with: at least one byte, and not necessarily a whole PDU.
	Transceive(ctx context.Context, pdu []byte) ([]byte, error)

	// Read returns more of the server's answer.
	Read(ctx context.Context) ([]byte, error)
}

// Client calls one interface over a bound connection. It is not safe for
// concurrent use: calls on one pipe are answered in order.
type Client struct {
	t       Transport
	callID  uint32
	maxXmit int // largest fragment the client may send
	maxRecv int // largest fragment the server may send
	pending []byte
}

// ErrBindRejected means the server does not offer the interface with the
// NDR transfer syntax.
var ErrBindRejected = errors.New("dcerpc: server rejected the bind")

// Bind binds iface over t with the NDR transfer syntax (C706 section
// 12.6.4.3) and returns a client for calls on it.
func Bind(ctx context.Context, t Transport, iface SyntaxID) (*Client, error) {
	c := &Client{t: t, callID: 1}
	b := appendHeader(nil, ptypeBind, pfcFirstFrag|pfcLastFrag, c.callID)
	b = le.AppendUint16(b, maxFrag) // max_xmit_frag
	b = le.AppendUint16(b, maxFrag) // max_recv_frag
	b = le.AppendUint32(b, 0)       // assoc_group_id: a new group
	b = append(b, 1, 0, 0, 0)       // n_context_elem, reserved, reserved2
	b = le.AppendUint16(b, contextID)
	b = append(b, 1, 0) // n_transfer_syn, reserved
	b = appendSyntax(b, iface)
	b = appendSyntax(b, NDR)
	b, err := finish(b)
	if err != nil {
		return nil, err
	}
	in, err := t.Transceive(ctx, b)
	if err != nil {
		return nil, err
	}
	c.pending = in
	pdu, h, err := c.next(ctx, maxFrag)
	if err != nil {
		return nil, err
	}
	if h.callID != c.callID {
		return nil, fmt.Errorf("%w: bind answer for call %d", ErrProtocol, h.callID)
	}
	switch h.ptype {
	case ptypeBindAck:
	case ptypeBindNak:
		reason := uint16(0)
		if len(pdu) >= headerSize+2 {
			reason = le.Uint16(pdu[headerSize:])
		}
		return nil, fmt.Errorf("%w: bind_nak reason %d", ErrBindRejected, reason)
	default:
		return nil, fmt.Errorf("%w: PDU type %d in answer to bind", ErrProtocol, h.ptype)
	}
	if err := c.parseBindAck(pdu); err != nil {
		return nil, err
	}
	c.callID++
	return c, nil
}

// parseBindAck checks a bind_ack (C706 section 12.6.4.4) and takes the
// fragment sizes from it.
func (c *Client) parseBindAck(pdu []byte) error {
	const fixed = headerSize + 8 + 2 // sizes, assoc_group_id, sec_addr length
	if len(pdu) < fixed {
		return fmt.Errorf("%w: %d-byte bind_ack", ErrProtocol, len(pdu))
	}
	xmit, recv := int(le.Uint16(pdu[16:])), int(le.Uint16(pdu[18:]))
	if xmit < minFrag || recv < minFrag {
		return fmt.Errorf("%w: bind_ack fragment sizes %d and %d", ErrProtocol, xmit, recv)
	}
	// The server's transmit size is the client's receive size and the
	// other way round (C706 section 12.6.2).
	c.maxRecv, c.maxXmit = min(xmit, maxFrag), min(recv, maxFrag)
	off := fixed + int(le.Uint16(pdu[24:]))
	off = (off + 3) &^ 3 // pad2: restore 4-octet alignment
	if off+4 > len(pdu) {
		return fmt.Errorf("%w: bind_ack ends in its secondary address", ErrProtocol)
	}
	n := int(pdu[off])
	off += 4
	if n < 1 || off+24*n > len(pdu) {
		return fmt.Errorf("%w: bind_ack with %d results in %d bytes", ErrProtocol, n, len(pdu))
	}
	// One context was offered, so the first result answers it.
	result, reason := le.Uint16(pdu[off:]), le.Uint16(pdu[off+2:])
	if result != 0 {
		return fmt.Errorf("%w: result %d, reason %d", ErrBindRejected, result, reason)
	}
	var syn SyntaxID
	copy(syn.UUID[:], pdu[off+4:off+20])
	syn.Version = le.Uint32(pdu[off+20:])
	if syn != NDR {
		return fmt.Errorf("%w: accepted transfer syntax %x v%d", ErrProtocol, syn.UUID, syn.Version)
	}
	return nil
}

// next returns the next whole PDU from the transport, reading more as
// needed. limit bounds frag_length.
func (c *Client) next(ctx context.Context, limit int) ([]byte, header, error) {
	for {
		if len(c.pending) >= headerSize {
			n := int(le.Uint16(c.pending[8:]))
			if n < headerSize || n > limit {
				return nil, header{}, fmt.Errorf("%w: frag_length %d, limit %d", ErrProtocol, n, limit)
			}
			if len(c.pending) >= n {
				pdu := c.pending[:n:n]
				c.pending = c.pending[n:]
				h, err := parseHeader(pdu)
				return pdu, h, err
			}
		}
		more, err := c.t.Read(ctx)
		if err != nil {
			return nil, header{}, err
		}
		if len(more) == 0 {
			return nil, header{}, fmt.Errorf("%w: empty read inside a PDU", ErrProtocol)
		}
		c.pending = append(c.pending, more...)
	}
}
