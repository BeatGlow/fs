package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Errors returned by the decoder. They are wrapped with context; test with
// [errors.Is].
var (
	// ErrShort means the data ended before a field was complete.
	ErrShort = errors.New("sftp wire: short data")

	// ErrTooLong means a string, count or frame exceeds a configured limit.
	ErrTooLong = errors.New("sftp wire: length exceeds limit")

	// ErrTrailing means bytes remain after a message was fully decoded.
	ErrTrailing = errors.New("sftp wire: trailing bytes")

	// ErrBadAttrs means an ATTRS value has unknown flags.
	ErrBadAttrs = errors.New("sftp wire: bad attributes")

	// ErrUnknownType means the packet type has no message struct.
	ErrUnknownType = errors.New("sftp wire: unknown packet type")

	// ErrBadFrame means a frame header is invalid (zero length).
	ErrBadFrame = errors.New("sftp wire: bad frame")
)

// Default limits.
const (
	// DefaultMaxRead is the largest READ the client asks for by default.
	DefaultMaxRead = 256 << 10

	// PacketSlack is added to a data size to get a packet size: the frame
	// header, the request ID and the string length with room to spare.
	PacketSlack = 1 << 10

	// DefaultMaxPacket is the default [Limits.MaxPacket]: 256 KiB of data
	// plus header.
	DefaultMaxPacket = DefaultMaxRead + PacketSlack

	// DefaultMaxNames is the default [Limits.MaxNames].
	DefaultMaxNames = 1 << 16

	// DefaultMaxExtensions is the default [Limits.MaxExtensions].
	DefaultMaxExtensions = 256

	// DefaultMaxString is the default [Limits.MaxString] for names, paths,
	// messages and extension data. Data payloads are bounded by the packet.
	DefaultMaxString = 64 << 10
)

// Limits bounds what the decoder accepts. A zero field takes its default.
type Limits struct {
	// MaxPacket is the largest frame length (type byte plus payload) in
	// bytes. Default [DefaultMaxPacket].
	MaxPacket uint32

	// MaxString is the longest path, name, message or extension string in
	// bytes. Default [DefaultMaxString], and never more than MaxPacket.
	MaxString uint32

	// MaxNames is the most entries accepted in one NAME packet. Default
	// [DefaultMaxNames].
	MaxNames uint32

	// MaxExtensions is the most extension pairs accepted in VERSION, INIT or
	// ATTRS. Default [DefaultMaxExtensions].
	MaxExtensions uint32
}

// Resolved returns l with defaults filled in.
func (l Limits) Resolved() Limits {
	if l.MaxPacket == 0 {
		l.MaxPacket = DefaultMaxPacket
	}
	if l.MaxString == 0 {
		l.MaxString = DefaultMaxString
	}
	l.MaxString = min(l.MaxString, l.MaxPacket)
	if l.MaxNames == 0 {
		l.MaxNames = DefaultMaxNames
	}
	if l.MaxExtensions == 0 {
		l.MaxExtensions = DefaultMaxExtensions
	}
	return l
}

// Encoder appends SFTP primitives to a byte slice. The zero value is ready
// to use; Encoder methods never fail.
type Encoder struct {
	buf []byte
}

// NewEncoder returns an [Encoder] that appends to buf.
func NewEncoder(buf []byte) *Encoder { return &Encoder{buf: buf} }

// Bytes returns the encoded bytes.
func (e *Encoder) Bytes() []byte { return e.buf }

// Byte appends one byte.
func (e *Encoder) Byte(v byte) { e.buf = append(e.buf, v) }

// Uint32 appends a big-endian uint32.
func (e *Encoder) Uint32(v uint32) { e.buf = binary.BigEndian.AppendUint32(e.buf, v) }

// Uint64 appends a big-endian uint64.
func (e *Encoder) Uint64(v uint64) { e.buf = binary.BigEndian.AppendUint64(e.buf, v) }

// String appends a length-prefixed string.
func (e *Encoder) String(s string) {
	e.Uint32(uint32(len(s))) //nolint:gosec // strings built by this package fit in a packet
	e.buf = append(e.buf, s...)
}

// ByteString appends a length-prefixed byte string.
func (e *Encoder) ByteString(b []byte) {
	e.Uint32(uint32(len(b))) //nolint:gosec // see String
	e.buf = append(e.buf, b...)
}

// Raw appends b without a length prefix.
func (e *Encoder) Raw(b []byte) { e.buf = append(e.buf, b...) }

// Decoder reads SFTP primitives from a byte slice. The first failure sticks:
// later reads return zero values and [Decoder.Err] reports the first error.
type Decoder struct {
	b   []byte
	err error
	lim Limits
}

// NewDecoder returns a [Decoder] over b. lim is resolved; the zero [Limits]
// selects the defaults.
func NewDecoder(b []byte, lim Limits) *Decoder {
	return &Decoder{b: b, lim: lim.Resolved()}
}

// Err returns the first error, or nil.
func (d *Decoder) Err() error { return d.err }

// Remaining returns the number of unread bytes.
func (d *Decoder) Remaining() int { return len(d.b) }

// Rest returns a copy of the unread bytes and consumes them.
func (d *Decoder) Rest() []byte {
	if d.err != nil {
		return nil
	}
	out := append([]byte(nil), d.b...)
	d.b = nil
	return out
}

// Finish returns the decoder's error, or [ErrTrailing] if bytes remain.
func (d *Decoder) Finish() error {
	if d.err == nil && len(d.b) > 0 {
		d.err = fmt.Errorf("%w: %d bytes", ErrTrailing, len(d.b))
	}
	return d.err
}

func (d *Decoder) fail(err error) {
	if d.err == nil {
		d.err = err
		d.b = nil
	}
}

func (d *Decoder) take(n int, what string) []byte {
	if d.err != nil {
		return nil
	}
	if n > len(d.b) {
		d.fail(fmt.Errorf("%w: %s needs %d bytes, have %d", ErrShort, what, n, len(d.b)))
		return nil
	}
	out := d.b[:n:n]
	d.b = d.b[n:]
	return out
}

// Byte reads one byte.
func (d *Decoder) Byte() byte {
	b := d.take(1, "byte")
	if b == nil {
		return 0
	}
	return b[0]
}

// Uint32 reads a big-endian uint32.
func (d *Decoder) Uint32() uint32 {
	b := d.take(4, "uint32")
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

// Uint64 reads a big-endian uint64.
func (d *Decoder) Uint64() uint64 {
	b := d.take(8, "uint64")
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

// bytesLimit reads a length-prefixed string of at most limit bytes and returns a
// copy.
func (d *Decoder) bytesLimit(limit uint32, what string) []byte {
	n := d.Uint32()
	if d.err != nil {
		return nil
	}
	if n > limit {
		d.fail(fmt.Errorf("%w: %s of %d bytes, limit %d", ErrTooLong, what, n, limit))
		return nil
	}
	b := d.take(int(n), what)
	if d.err != nil {
		return nil
	}
	return append([]byte{}, b...)
}

// ByteString reads a length-prefixed string of at most [Limits.MaxString]
// bytes and returns a copy.
func (d *Decoder) ByteString() []byte { return d.bytesLimit(d.lim.MaxString, "string") }

// String reads a length-prefixed string of at most [Limits.MaxString] bytes.
func (d *Decoder) String() string { return string(d.ByteString()) }

// Data reads a length-prefixed string bounded only by the packet size, for
// file data, and returns a copy.
func (d *Decoder) Data() []byte { return d.bytesLimit(d.lim.MaxPacket, "data") }

// Handle reads a handle string, at most [MaxHandleLen] bytes.
func (d *Decoder) Handle() string { return string(d.bytesLimit(MaxHandleLen, "handle")) }

// count reads a uint32 count of items that each need at least minSize bytes
// and checks it against limit and the bytes left.
func (d *Decoder) count(limit uint32, minSize int, what string) int {
	n := d.Uint32()
	if d.err != nil {
		return 0
	}
	if n > limit {
		d.fail(fmt.Errorf("%w: %d %s, limit %d", ErrTooLong, n, what, limit))
		return 0
	}
	if uint64(n)*uint64(minSize) > uint64(len(d.b)) { //nolint:gosec // minSize and len are non-negative
		d.fail(fmt.Errorf("%w: %d %s need more than the %d bytes left", ErrShort, n, what, len(d.b)))
		return 0
	}
	return int(n)
}
