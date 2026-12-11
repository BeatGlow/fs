package dcerpc

import (
	"fmt"
	"unicode/utf16"
)

// Encoder writes NDR 2.0 little-endian (C706 chapter 14). Offsets are
// counted from the start of the stub, which the PDU keeps 8-byte aligned.
// Referents of embedded pointers are written by the caller in the order
// C706 section 14.3.12.3 gives.
type Encoder struct {
	b   []byte
	ref uint32
}

// Bytes returns the encoded stub.
func (e *Encoder) Bytes() []byte { return e.b }

// Align pads to a multiple of n bytes, which must be a power of two.
func (e *Encoder) Align(n int) {
	for len(e.b)&(n-1) != 0 {
		e.b = append(e.b, 0)
	}
}

// Uint16 writes an unsigned short.
func (e *Encoder) Uint16(v uint16) {
	e.Align(2)
	e.b = le.AppendUint16(e.b, v)
}

// Uint32 writes an unsigned long.
func (e *Encoder) Uint32(v uint32) {
	e.Align(4)
	e.b = le.AppendUint32(e.b, v)
}

// Pointer writes a unique or full pointer: 0 for null, otherwise a fresh
// referent identifier. The caller writes the referent when it is due.
func (e *Encoder) Pointer(nonNull bool) {
	if !nonNull {
		e.Uint32(0)
		return
	}
	e.ref++
	e.Uint32(e.ref)
}

// String writes s as a conformant varying string of UTF-16 code units
// with its terminating NUL ([string] wchar_t*, C706 section 14.3.4.2).
func (e *Encoder) String(s string) {
	u := utf16.Encode([]rune(s))
	n := uint32(len(u) + 1) //nolint:gosec // strings here are short
	e.Uint32(n)             // maximum count
	e.Uint32(0)             // offset
	e.Uint32(n)             // actual count
	for _, c := range u {
		e.b = le.AppendUint16(e.b, c)
	}
	e.b = le.AppendUint16(e.b, 0)
}

// Decoder reads NDR 2.0 little-endian from a stub. The first error sticks:
// later reads return zero values, and Err reports it.
type Decoder struct {
	b   []byte
	off int
	err error
}

// NewDecoder returns a [Decoder] over stub.
func NewDecoder(stub []byte) *Decoder { return &Decoder{b: stub} }

// Err returns the first decoding error, or nil.
func (d *Decoder) Err() error { return d.err }

// Remaining returns the number of bytes not yet read.
func (d *Decoder) Remaining() int { return len(d.b) - d.off }

func (d *Decoder) fail(format string, args ...any) {
	if d.err == nil {
		d.err = fmt.Errorf("%w: NDR at offset %d: %s", ErrProtocol, d.off, fmt.Sprintf(format, args...))
	}
}

// Align skips to a multiple of n bytes.
func (d *Decoder) Align(n int) {
	off := (d.off + n - 1) &^ (n - 1)
	if off > len(d.b) {
		d.fail("alignment past the end")
		return
	}
	d.off = off
}

func (d *Decoder) take(n int) []byte {
	if d.err != nil {
		return nil
	}
	if n < 0 || n > len(d.b)-d.off {
		d.fail("%d bytes wanted, %d left", n, len(d.b)-d.off)
		return nil
	}
	p := d.b[d.off : d.off+n]
	d.off += n
	return p
}

// Uint16 reads an unsigned short.
func (d *Decoder) Uint16() uint16 {
	d.Align(2)
	if p := d.take(2); p != nil {
		return le.Uint16(p)
	}
	return 0
}

// Uint32 reads an unsigned long.
func (d *Decoder) Uint32() uint32 {
	d.Align(4)
	if p := d.take(4); p != nil {
		return le.Uint32(p)
	}
	return 0
}

// Pointer reads a unique or full pointer and reports whether it is
// non-null; its referent follows where the caller expects it.
func (d *Decoder) Pointer() bool { return d.Uint32() != 0 }

// String reads a conformant varying string of UTF-16 code units and drops
// one terminating NUL. It checks the counts against each other and
// against the bytes left before using them, and rejects strings longer
// than maxUnits code units.
func (d *Decoder) String(maxUnits int) string {
	maxCount, offset, actual := d.Uint32(), d.Uint32(), d.Uint32()
	if d.err != nil {
		return ""
	}
	switch {
	case offset != 0:
		d.fail("string offset %d", offset)
	case actual > maxCount:
		d.fail("string of %d units in %d", actual, maxCount)
	case int64(actual) > int64(maxUnits)+1:
		d.fail("string of %d units, limit %d", actual, maxUnits)
	}
	p := d.take(2 * int(actual))
	if p == nil {
		return ""
	}
	u := make([]uint16, len(p)/2)
	for i := range u {
		u[i] = le.Uint16(p[2*i:])
	}
	if n := len(u); n > 0 && u[n-1] == 0 {
		u = u[:n-1]
	}
	return string(utf16.Decode(u))
}
