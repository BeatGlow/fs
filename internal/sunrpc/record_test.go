package sunrpc

import (
	"bytes"
	"fmt"
	"testing"
)

// writeFramed must put the same bytes on the wire as writeRecord, for a
// record in one fragment and for one that has to be split.
func TestWriteFramedMatchesWriteRecord(t *testing.T) {
	t.Parallel()
	tests := []struct {
		payloadLen int
		maxFrag    int
	}{
		{payloadLen: 1, maxFrag: 8},
		{payloadLen: 8, maxFrag: 8},
		{payloadLen: 9, maxFrag: 8},
		{payloadLen: 40, maxFrag: 8},
		{payloadLen: 100, maxFrag: 1 << 20},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%d_in_%d", tt.payloadLen, tt.maxFrag), func(t *testing.T) {
			t.Parallel()
			payload := bytes.Repeat([]byte{0xAB}, tt.payloadLen)
			var want, got bytes.Buffer
			if err := writeRecord(&bufferConn{buf: &want}, payload, tt.maxFrag); err != nil {
				t.Fatal(err)
			}
			framed := append(make([]byte, recordHeaderLen), payload...)
			if err := writeFramed(&bufferConn{buf: &got}, framed, tt.maxFrag); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want.Bytes()) {
				t.Errorf("writeFramed wrote % x, want % x", got.Bytes(), want.Bytes())
			}
			rec, err := readRecord(bufioReader(got.Bytes()), 1<<20)
			if err != nil || !bytes.Equal(rec, payload) {
				t.Errorf("readRecord = %d bytes, %v, want the %d payload bytes", len(rec), err, len(payload))
			}
		})
	}
}
