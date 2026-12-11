package wire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// Marshal appends the framed form of m (length, type, payload) to buf. It
// fails with [ErrTooLong] if the frame would exceed limit bytes (0 means
// [DefaultMaxPacket]).
func Marshal(buf []byte, m Message, limit uint32) ([]byte, error) {
	if limit == 0 {
		limit = DefaultMaxPacket
	}
	start := len(buf)
	e := NewEncoder(append(buf, 0, 0, 0, 0, byte(m.Type())))
	m.encode(e)
	out := e.Bytes()
	n := len(out) - start - 4
	if uint64(n) > uint64(limit) { //nolint:gosec // n is a length
		return buf, fmt.Errorf("%w: %v frame of %d bytes, limit %d", ErrTooLong, m.Type(), n, limit)
	}
	binary.BigEndian.PutUint32(out[start:], uint32(n)) //nolint:gosec // n <= max
	return out, nil
}

// ReadFrame reads one frame from r and returns its type and payload. A
// length above limit (0 means [DefaultMaxPacket]) is [ErrTooLong] and the body
// is not read. A zero length is [ErrBadFrame]. A clean end of stream before
// the first byte is [io.EOF]; an end in the middle is [io.ErrUnexpectedEOF].
func ReadFrame(r io.Reader, limit uint32) (Type, []byte, error) {
	if limit == 0 {
		limit = DefaultMaxPacket
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return 0, nil, fmt.Errorf("%w: zero length", ErrBadFrame)
	}
	if n > limit {
		return 0, nil, fmt.Errorf("%w: frame of %d bytes, limit %d", ErrTooLong, n, limit)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return Type(body[0]), body[1:], nil
}

// ParseFrame is [ReadFrame] over a byte slice that holds exactly one frame.
func ParseFrame(b []byte, limit uint32) (Type, []byte, error) {
	r := bytes.NewReader(b)
	t, p, err := ReadFrame(r, limit)
	if err != nil {
		return 0, nil, err
	}
	if r.Len() > 0 {
		return 0, nil, fmt.Errorf("%w: %d bytes after frame", ErrTrailing, r.Len())
	}
	return t, p, nil
}
