package session

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Direct TCP transport framing (MS-SMB2 section 2.1): each SMB2 message,
// or compound chain, is preceded by a zero byte and a 24-bit big-endian
// length.
const (
	frameHeaderSize = 4

	// maxFrameLength is the largest length the 24-bit field can express.
	maxFrameLength = 1<<24 - 1

	// defaultMaxFrame is the largest frame accepted by default: an 8 MiB
	// READ plus room for headers.
	defaultMaxFrame = 8<<20 + 64<<10
)

// readFrame reads one frame from r and returns its payload. It rejects a
// non-zero first byte and lengths above maxFrame before allocating.
func readFrame(r io.Reader, maxFrame int) ([]byte, error) {
	var hdr [frameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, fmt.Errorf("%w: frame type byte %#02x", ErrProtocol, hdr[0])
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n == 0 || n > maxFrame {
		return nil, fmt.Errorf("%w: frame length %d (limit %d)", ErrProtocol, n, maxFrame)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf, nil
}

// startFrame appends a frame header placeholder to b; finishFrame fills in
// the length once the message is complete.
func startFrame(b []byte) []byte { return append(b, 0, 0, 0, 0) }

// finishFrame sets the length of the frame that starts at b[0].
func finishFrame(b []byte) error {
	n := len(b) - frameHeaderSize
	if n <= 0 || n > maxFrameLength {
		return fmt.Errorf("smb session: frame of %d bytes", n)
	}
	binary.BigEndian.PutUint32(b, uint32(n)) //nolint:gosec // checked above
	return nil
}
