package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestTransformHeader(t *testing.T) {
	t.Parallel()
	h := TransformHeader{
		Signature:           [16]byte{1, 2, 3},
		Nonce:               [16]byte{4, 5, 6},
		OriginalMessageSize: 0x01020304,
		Flags:               TransformEncrypted,
		SessionID:           0x1122334455667788,
	}
	b := AppendTransformHeader([]byte("xx"), &h)[2:]
	if len(b) != TransformHeaderSize || !bytes.Equal(b[:4], ProtocolTransform) {
		t.Fatalf("header % x", b)
	}
	if le.Uint16(b[40:]) != 0 || le.Uint16(b[42:]) != 1 || le.Uint64(b[44:]) != h.SessionID || le.Uint32(b[36:]) != h.OriginalMessageSize {
		t.Errorf("field layout % x", b)
	}
	if aad := TransformAAD(b); len(aad) != 32 || aad[0] != 4 {
		t.Errorf("AAD % x", aad)
	}
	got, err := DecodeTransformHeader(b)
	if err != nil || *got != h {
		t.Errorf("DecodeTransformHeader = %+v, %v", got, err)
	}
	if _, err := DecodeTransformHeader(b[:51]); !errors.Is(err, errShort) {
		t.Errorf("short header: %v", err)
	}
	bad := bytes.Clone(b)
	bad[0] = 0xFE
	if _, err := DecodeTransformHeader(bad); err == nil {
		t.Error("SMB2 protocol id accepted as a transform header")
	}
}

func FuzzTransform(f *testing.F) {
	f.Add(AppendTransformHeader(nil, &TransformHeader{Flags: 1, OriginalMessageSize: 64}))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := DecodeTransformHeader(b)
		if err != nil {
			return
		}
		if got := AppendTransformHeader(nil, h); !bytes.Equal(got[:40], b[:40]) || !bytes.Equal(got[42:], b[42:TransformHeaderSize]) {
			t.Fatalf("round trip % x -> % x", b[:TransformHeaderSize], got)
		}
	})
}
