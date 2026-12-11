package smbtest

import "slices"

// validateNegotiateSize is the size of a VALIDATE_NEGOTIATE_INFO response
// ([MS-SMB2] 2.2.32.6) and of the fixed part of the request (2.2.31.4).
const validateNegotiateSize = 24

// implements3x reports whether the server implements a dialect of the SMB
// 3.x family, which is when 3.3.5.15.12 applies.
func (o *Options) implements3x() bool {
	return slices.ContainsFunc(o.Dialects, func(d uint16) bool { return d >= Dialect300 })
}

// validateNegotiate processes FSCTL_VALIDATE_NEGOTIATE_INFO (3.3.5.15.12).
// Every mismatch with what the connection negotiated terminates the
// connection, and so does any such request on a 3.1.1 connection. An input
// buffer too short for the structure it announces fails with
// STATUS_INVALID_PARAMETER, which 3.3.5.15.12 leaves open. With
// Options.BadValidateNegotiate the response names the wrong dialect.
func (c *conn) validateNegotiate(ctx *reqCtx) result {
	body := ctx.body
	hangup := result{hangup: true}
	if c.dialect == Dialect311 {
		return hangup
	}
	if le.Uint32(body[44:]) < validateNegotiateSize { // MaxOutputResponse
		return hangup
	}
	in, valid := span(ctx.msg, int(le.Uint32(body[24:])), int(le.Uint32(body[28:])))
	if !valid || len(in) < validateNegotiateSize {
		return fail(StatusInvalidParameter)
	}
	n := int(le.Uint16(in[22:]))
	if len(in) < validateNegotiateSize+2*n {
		return fail(StatusInvalidParameter)
	}
	dialects := make([]uint16, n)
	for i := range dialects {
		dialects[i] = le.Uint16(in[validateNegotiateSize+2*i:])
	}

	o := &c.s.opts
	neg := &c.neg
	if slices.Contains(o.Dialects, Dialect311) && !slices.Equal(dialects, neg.clientDialects) {
		return hangup
	}
	var best uint16
	for _, d := range o.Dialects {
		if d > best && slices.Contains(dialects, d) {
			best = d
		}
	}
	switch {
	case best == 0 || best != c.dialect,
		[16]byte(in[4:20]) != neg.clientGUID,
		le.Uint16(in[20:]) != neg.clientSecMode,
		le.Uint32(in) != neg.clientCaps:
		return hangup
	}

	dialect := c.dialect
	if o.BadValidateNegotiate {
		dialect = Dialect202
		if c.dialect == Dialect202 {
			dialect = Dialect210
		}
	}
	out := make([]byte, validateNegotiateSize)
	le.PutUint32(out[0:], neg.caps)
	copy(out[4:20], o.ServerGUID[:])
	le.PutUint16(out[20:], neg.secMode)
	le.PutUint16(out[22:], dialect)

	b := make([]byte, 48, 48+len(out))
	le.PutUint16(b[0:], 49)
	le.PutUint32(b[4:], fsctlValidateNegotiateInfo)
	copy(b[8:24], allOnes[:])
	le.PutUint32(b[24:], headerSize+48) // InputOffset; InputCount 0
	le.PutUint32(b[32:], headerSize+48) // OutputOffset, already 8-aligned
	le.PutUint32(b[36:], validateNegotiateSize)
	return ok(append(b, out...))
}
