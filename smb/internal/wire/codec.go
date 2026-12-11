package wire

import (
	"encoding/binary"
	"errors"
	"math"
)

// Errors returned by the decoders. They are wrapped with context; test with
// [errors.Is].
var (
	// errShort means the message ended before a field was complete.
	errShort = errors.New("smb wire: short message")

	// ErrMalformed means a field holds a value the specification does not
	// allow, such as a wrong StructureSize or an offset outside the message.
	ErrMalformed = errors.New("smb wire: malformed message")

	// errTooMany means a count exceeds the decoder's limit.
	errTooMany = errors.New("smb wire: count exceeds limit")
)

var le = binary.LittleEndian

// maxU32Int is the largest multiple of 8 that fits an int32.
const maxU32Int = math.MaxInt32 &^ 7

// u32Int reads a little-endian uint32 length or offset as an int. A value
// above maxU32Int comes back as maxU32Int, so it stays positive where int
// has 32 bits. Every such value is far past any message, so the bounds
// checks reject it on all platforms alike; being a multiple of 8, it fails
// those checks rather than an alignment check.
func u32Int(b []byte) int {
	v := le.Uint32(b)
	if v > maxU32Int {
		return maxU32Int
	}
	return int(v)
}

// field returns b[off:off+n] or ErrShort. It never panics, whatever off and
// n are.
func field(b []byte, off, n int) ([]byte, error) {
	if off < 0 || n < 0 || off > len(b) || n > len(b)-off {
		return nil, errShort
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
