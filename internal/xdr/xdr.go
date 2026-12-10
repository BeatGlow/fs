// Package xdr implements the External Data Representation standard
// (RFC 4506) used by ONC RPC and NFS.
//
// Encoding appends to a byte slice and cannot fail except for values that
// violate a declared limit. Decoding operates on a complete in-memory
// buffer (one RPC record) and enforces Limits so that untrusted input
// cannot cause large allocations.
package xdr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Marshaler is implemented by types that can encode themselves as XDR.
type Marshaler interface {
	MarshalXDR(e *Encoder) error
}

// Unmarshaler is implemented by types that can decode themselves from XDR.
type Unmarshaler interface {
	UnmarshalXDR(d *Decoder) error
}

var (
	// ErrShortBuffer is returned when the input ends before a value is complete.
	ErrShortBuffer = errors.New("xdr: short buffer")
	// ErrTooLarge is returned when a length exceeds a declared or configured limit.
	ErrTooLarge = errors.New("xdr: length exceeds limit")
	// ErrInvalid is returned for malformed values, such as a non-zero
	// padding byte, a boolean other than 0 or 1, or an unknown union arm.
	ErrInvalid = errors.New("xdr: invalid value")
)

// Limits bounds what a Decoder accepts. A zero field means "use the default".
type Limits struct {
	MaxOpaque int // maximum variable-length opaque or string length in bytes
	MaxArray  int // maximum number of elements in a variable-length array
	MaxDepth  int // maximum nesting depth for optional-data (linked list) chains
}

// DefaultLimits are used for zero Limits fields.
var DefaultLimits = Limits{MaxOpaque: 1 << 20, MaxArray: 1 << 16, MaxDepth: 1 << 16}

func (l Limits) withDefaults() Limits {
	if l.MaxOpaque <= 0 {
		l.MaxOpaque = DefaultLimits.MaxOpaque
	}
	if l.MaxArray <= 0 {
		l.MaxArray = DefaultLimits.MaxArray
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultLimits.MaxDepth
	}
	return l
}

func pad(n int) int { return (4 - n%4) % 4 }

// Encoder appends XDR-encoded values to a buffer.
// The zero value is ready to use.
type Encoder struct {
	buf []byte
}

// NewEncoder returns an Encoder that appends to buf.
func NewEncoder(buf []byte) *Encoder { return &Encoder{buf: buf} }

// Bytes returns the encoded bytes.
func (e *Encoder) Bytes() []byte { return e.buf }

// Len returns the number of encoded bytes.
func (e *Encoder) Len() int { return len(e.buf) }

// Reset discards the encoded bytes but keeps the allocated capacity.
func (e *Encoder) Reset() { e.buf = e.buf[:0] }

// Uint32 encodes an unsigned int.
func (e *Encoder) Uint32(v uint32) { e.buf = binary.BigEndian.AppendUint32(e.buf, v) }

// Int32 encodes an int (also used for enums).
func (e *Encoder) Int32(v int32) { e.Uint32(uint32(v)) }

// Uint64 encodes an unsigned hyper.
func (e *Encoder) Uint64(v uint64) { e.buf = binary.BigEndian.AppendUint64(e.buf, v) }

// Int64 encodes a hyper.
func (e *Encoder) Int64(v int64) { e.Uint64(uint64(v)) }

// Bool encodes a bool.
func (e *Encoder) Bool(v bool) {
	if v {
		e.Uint32(1)
		return
	}
	e.Uint32(0)
}

// FixedOpaque encodes fixed-length opaque data (no length prefix) plus padding.
func (e *Encoder) FixedOpaque(b []byte) {
	e.buf = append(e.buf, b...)
	e.buf = append(e.buf, make([]byte, pad(len(b)))...)
}

// Opaque encodes variable-length opaque data. maxLen is the declared maximum
// (0 means unbounded); exceeding it returns ErrTooLarge.
func (e *Encoder) Opaque(b []byte, maxLen int) error {
	if int64(len(b)) > math.MaxUint32 || (maxLen > 0 && len(b) > maxLen) {
		return fmt.Errorf("opaque of %d bytes, max %d: %w", len(b), maxLen, ErrTooLarge)
	}
	e.Uint32(uint32(len(b)))
	e.FixedOpaque(b)
	return nil
}

// String encodes a string with declared maximum max (0 means unbounded).
func (e *Encoder) String(s string, maxLen int) error {
	if maxLen > 0 && len(s) > maxLen {
		return fmt.Errorf("string of %d bytes, max %d: %w", len(s), maxLen, ErrTooLarge)
	}
	e.Uint32(uint32(len(s)))
	e.buf = append(e.buf, s...)
	e.buf = append(e.buf, make([]byte, pad(len(s)))...)
	return nil
}

// ArrayLen encodes the length prefix of a variable-length array.
func (e *Encoder) ArrayLen(n, maxLen int) error {
	if n < 0 || int64(n) > math.MaxUint32 || (maxLen > 0 && n > maxLen) {
		return fmt.Errorf("array of %d elements, max %d: %w", n, maxLen, ErrTooLarge)
	}
	e.Uint32(uint32(n))
	return nil
}

// Decoder reads XDR values from an in-memory buffer.
type Decoder struct {
	buf    []byte
	off    int
	limits Limits
	depth  int
	alias  int // opaque values of at least this many bytes alias buf; 0 means always copy
}

// NewDecoder returns a Decoder reading buf with the given limits.
func NewDecoder(buf []byte, limits Limits) *Decoder {
	return &Decoder{buf: buf, limits: limits.withDefaults()}
}

// AliasOpaque makes [Decoder.Opaque] and [Decoder.FixedOpaque] return a slice
// of the input buffer, with its capacity clipped to its length, instead of a
// copy, for values of at least minLen bytes. Smaller values are still
// copied, so a small result never pins a large buffer. A minLen of zero or
// less restores copying for all values.
//
// Use it only when the caller owns the input buffer exclusively and neither
// it nor anything that keeps a returned slice modifies the buffer afterwards.
// A returned slice keeps the whole buffer alive.
func (d *Decoder) AliasOpaque(minLen int) { d.alias = max(minLen, 0) }

// Limits returns the effective limits.
func (d *Decoder) Limits() Limits { return d.limits }

// Remaining returns the number of unread bytes.
func (d *Decoder) Remaining() int { return len(d.buf) - d.off }

// Offset returns the number of bytes consumed so far.
func (d *Decoder) Offset() int { return d.off }

func (d *Decoder) take(n int) ([]byte, error) {
	if n < 0 || n > d.Remaining() {
		return nil, ErrShortBuffer
	}
	b := d.buf[d.off : d.off+n]
	d.off += n
	return b, nil
}

// Uint32 decodes an unsigned int.
func (d *Decoder) Uint32() (uint32, error) {
	b, err := d.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

// Int32 decodes an int (also used for enums).
func (d *Decoder) Int32() (int32, error) {
	v, err := d.Uint32()
	return int32(v), err
}

// Uint64 decodes an unsigned hyper.
func (d *Decoder) Uint64() (uint64, error) {
	b, err := d.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

// Int64 decodes a hyper.
func (d *Decoder) Int64() (int64, error) {
	v, err := d.Uint64()
	return int64(v), err
}

// Bool decodes a bool; values other than 0 and 1 are ErrInvalid.
func (d *Decoder) Bool() (bool, error) {
	v, err := d.Uint32()
	if err != nil {
		return false, err
	}
	switch v {
	case 0:
		return false, nil
	case 1:
		return true, nil
	}
	return false, fmt.Errorf("bool value %d: %w", v, ErrInvalid)
}

func (d *Decoder) skipPad(n int) error {
	p, err := d.take(pad(n))
	if err != nil {
		return err
	}
	for _, c := range p {
		if c != 0 {
			return fmt.Errorf("non-zero padding: %w", ErrInvalid)
		}
	}
	return nil
}

// FixedOpaque decodes n bytes of fixed-length opaque data plus padding.
// The returned slice is a copy unless [Decoder.AliasOpaque] applies.
func (d *Decoder) FixedOpaque(n int) ([]byte, error) {
	b, err := d.take(n)
	if err != nil {
		return nil, err
	}
	if err := d.skipPad(n); err != nil {
		return nil, err
	}
	if d.alias > 0 && n >= d.alias {
		return b[:n:n], nil
	}
	return append([]byte(nil), b...), nil
}

func (d *Decoder) length(maxLen int) (int, error) {
	n, err := d.Uint32()
	if err != nil {
		return 0, err
	}
	limit := d.limits.MaxOpaque
	if maxLen > 0 && maxLen < limit {
		limit = maxLen
	}
	if uint64(n) > uint64(limit) {
		return 0, fmt.Errorf("length %d, limit %d: %w", n, limit, ErrTooLarge)
	}
	if int(n) > d.Remaining() {
		return 0, ErrShortBuffer
	}
	return int(n), nil
}

// Opaque decodes variable-length opaque data with declared maximum maxLen
// (0 means unbounded, still subject to Limits.MaxOpaque). The result is a
// copy unless [Decoder.AliasOpaque] applies.
func (d *Decoder) Opaque(maxLen int) ([]byte, error) {
	n, err := d.length(maxLen)
	if err != nil {
		return nil, err
	}
	return d.FixedOpaque(n)
}

// String decodes a string with declared maximum maxLen.
func (d *Decoder) String(maxLen int) (string, error) {
	n, err := d.length(maxLen)
	if err != nil {
		return "", err
	}
	b, err := d.take(n)
	if err != nil {
		return "", err
	}
	s := string(b)
	if err := d.skipPad(n); err != nil {
		return "", err
	}
	return s, nil
}

// ArrayLen decodes the length prefix of a variable-length array with
// declared maximum max (0 means unbounded, still subject to Limits.MaxArray).
// Because every element occupies at least 4 bytes, lengths that cannot fit
// in the remaining input are rejected before any allocation.
func (d *Decoder) ArrayLen(maxLen int) (int, error) {
	n, err := d.Uint32()
	if err != nil {
		return 0, err
	}
	limit := d.limits.MaxArray
	if maxLen > 0 && maxLen < limit {
		limit = maxLen
	}
	if uint64(n) > uint64(limit) {
		return 0, fmt.Errorf("array length %d, limit %d: %w", n, limit, ErrTooLarge)
	}
	if uint64(n)*4 > uint64(d.Remaining()) {
		return 0, ErrShortBuffer
	}
	return int(n), nil
}

// Enter is called by generated code before decoding optional data
// (XDR "*T"), and Leave after it, to bound recursion depth.
func (d *Decoder) Enter() error {
	d.depth++
	if d.depth > d.limits.MaxDepth {
		return fmt.Errorf("nesting depth %d: %w", d.depth, ErrTooLarge)
	}
	return nil
}

// Leave undoes one Enter.
func (d *Decoder) Leave() { d.depth-- }
