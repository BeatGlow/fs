package wire

import (
	"encoding/binary"
	"errors"
)

// Errors returned by the decoders. They are wrapped with context; test with
// errors.Is.
var (
	// ErrShort means the message ended before a field was complete.
	ErrShort = errors.New("smb wire: short message")

	// ErrMalformed means a field holds a value the specification does not
	// allow, such as a wrong StructureSize or an offset outside the message.
	ErrMalformed = errors.New("smb wire: malformed message")

	// ErrTooMany means a count exceeds the decoder's limit.
	ErrTooMany = errors.New("smb wire: count exceeds limit")
)

var le = binary.LittleEndian

// field returns b[off:off+n] or ErrShort. It never panics, whatever off and
// n are.
func field(b []byte, off, n int) ([]byte, error) {
	if off < 0 || n < 0 || off > len(b) || n > len(b)-off {
		return nil, ErrShort
	}
	return b[off : off+n], nil
}

// u16 reads a little-endian uint16 at off.
func u16(b []byte, off int) (uint16, error) {
	f, err := field(b, off, 2)
	if err != nil {
		return 0, err
	}
	return le.Uint16(f), nil
}

// u32 reads a little-endian uint32 at off.
func u32(b []byte, off int) (uint32, error) {
	f, err := field(b, off, 4)
	if err != nil {
		return 0, err
	}
	return le.Uint32(f), nil
}

// align8 rounds n up to a multiple of 8.
func align8(n int) int { return (n + 7) &^ 7 }

// pad8 appends zero bytes to b until len(b)-base is a multiple of 8, where
// base is the index of the SMB2 header that offsets are measured from.
func pad8(b []byte, base int) []byte {
	for (len(b)-base)%8 != 0 {
		b = append(b, 0)
	}
	return b
}
