package sunrpc

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	lastFragment    = 1 << 31
	maxFragmentBits = lastFragment - 1
)

// readRecord reads one record (RFC 5531 §11), reassembling its fragments.
// Zero-length fragments are rejected, and the record is never allowed to
// grow beyond maxRecord bytes; the limit is checked before any allocation.
func readRecord(r *bufio.Reader, maxRecord uint32) ([]byte, error) {
	var rec []byte
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if len(rec) > 0 && err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		h := binary.BigEndian.Uint32(hdr[:])
		n := h & maxFragmentBits
		if n == 0 {
			return nil, fmt.Errorf("%w: zero-length fragment", ErrMalformed)
		}
		if uint64(len(rec))+uint64(n) > uint64(maxRecord) {
			return nil, fmt.Errorf("%w: more than %d bytes", ErrRecordTooLarge, maxRecord)
		}
		start := len(rec)
		rec = append(rec, make([]byte, n)...)
		if _, err := io.ReadFull(r, rec[start:]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if h&lastFragment != 0 {
			return rec, nil
		}
	}
}

// writeRecord writes payload as one record, split into fragments of at most
// maxFrag bytes. payload must not be empty. The caller serializes writers.
func writeRecord(w net.Conn, payload []byte, maxFrag int) error {
	for len(payload) > 0 {
		n := min(len(payload), maxFrag)
		h := uint32(n) //nolint:gosec // n <= maxFrag <= 2^31-1
		if n == len(payload) {
			h |= lastFragment
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], h)
		bufs := net.Buffers{hdr[:], payload[:n]}
		if _, err := bufs.WriteTo(w); err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}
