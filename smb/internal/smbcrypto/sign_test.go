package smbcrypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
)

// TestKDFBlocks checks the counter-mode structure: the first 32 bytes are
// one HMAC over [1] || label || 0 || context || [L], and a 256-bit key
// is that block, the L=256 variant of it, not a truncation of 128.
func TestKDFBlocks(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{7}, 16)
	block := func(i, bits uint32, label, ctx []byte) []byte {
		m := hmac.New(sha256.New, key)
		_ = binary.Write(m, binary.BigEndian, i)
		m.Write(label)
		m.Write([]byte{0})
		m.Write(ctx)
		_ = binary.Write(m, binary.BigEndian, bits)
		return m.Sum(nil)
	}
	tests := []struct {
		name  string
		bits  int
		label []byte
		ctx   []byte
		want  []byte
	}{
		{"signing 3.0", 128, LabelSigning30, ContextSigning30, block(1, 128, LabelSigning30, ContextSigning30)[:16]},
		{"signing 3.1.1", 128, LabelSigning311, bytes.Repeat([]byte{1}, 64), block(1, 128, LabelSigning311, bytes.Repeat([]byte{1}, 64))[:16]},
		{"256 bits", 256, []byte("x\x00"), []byte("y\x00"), block(1, 256, []byte("x\x00"), []byte("y\x00"))},
		{"384 bits", 384, []byte("x\x00"), nil, append(block(1, 384, []byte("x\x00"), nil), block(2, 384, []byte("x\x00"), nil)[:16]...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := KDF(key, tt.label, tt.ctx, tt.bits)
			if !bytes.Equal(got, tt.want) {
				t.Errorf("KDF = %x, want %x", got, tt.want)
			}
		})
	}
	if bytes.Equal(KDF(key, LabelSigning30, ContextSigning30, 128), KDF(key, LabelSigning311, ContextSigning30, 128)) {
		t.Error("different labels give the same key")
	}
}

// message returns a 100-byte message with a header-shaped prefix.
func message(mid uint64) []byte {
	m := make([]byte, 100)
	copy(m, "\xfeSMB")
	binary.LittleEndian.PutUint64(m[messageIDOffset:], mid)
	for i := headerSize; i < len(m); i++ {
		m[i] = byte(i)
	}
	return m
}

func TestSigner(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x42}, 16)
	for _, alg := range []uint16{SigningHMACSHA256, SigningAESCMAC, SigningAESGMAC} {
		s, err := NewSigner(alg, key)
		if err != nil {
			t.Fatal(err)
		}
		if s.Algorithm() != alg {
			t.Errorf("Algorithm = %d", s.Algorithm())
		}
		m := message(5)
		if err := s.Sign(m, false, false); err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(m[flagsOffset:])&flagSigned == 0 || bytes.Equal(m[signatureOffset:signatureOffset+16], make([]byte, 16)) {
			t.Errorf("alg %d: message not signed", alg)
		}
		if err := s.Verify(m, false, false); err != nil {
			t.Errorf("alg %d: Verify = %v", alg, err)
		}
		// Signing again gives the same signature: the field is taken as zero.
		again := bytes.Clone(m)
		_ = s.Sign(again, false, false)
		if !bytes.Equal(again, m) {
			t.Errorf("alg %d: re-signing changed the signature", alg)
		}
		for _, mut := range []struct {
			name string
			f    func([]byte)
		}{
			{"body bit", func(b []byte) { b[70] ^= 1 }},
			{"signature bit", func(b []byte) { b[signatureOffset] ^= 0x80 }},
			{"message id", func(b []byte) { b[messageIDOffset]++ }},
			{"signed flag cleared", func(b []byte) { b[flagsOffset] &^= flagSigned }},
		} {
			bad := bytes.Clone(m)
			mut.f(bad)
			if err := s.Verify(bad, false, false); !errors.Is(err, ErrBadSignature) {
				t.Errorf("alg %d, %s: Verify = %v", alg, mut.name, err)
			}
		}
		if err := s.Verify(m[:10], false, false); !errors.Is(err, ErrBadSignature) {
			t.Errorf("alg %d: short message verified", alg)
		}
		if err := s.Sign(make([]byte, 10), false, false); err == nil {
			t.Errorf("alg %d: short message signed", alg)
		}
		// Only GMAC binds the direction and the cancel bit, through its nonce.
		dirMatters := s.Verify(m, true, false) != nil
		cancelMatters := s.Verify(m, false, true) != nil
		if gmac := alg == SigningAESGMAC; dirMatters != gmac || cancelMatters != gmac {
			t.Errorf("alg %d: direction matters %v, cancel matters %v", alg, dirMatters, cancelMatters)
		}
	}
	for _, tt := range []struct {
		alg uint16
		key int
	}{{SigningAESCMAC, 15}, {SigningAESGMAC, 32}, {7, 16}} {
		if _, err := NewSigner(tt.alg, make([]byte, tt.key)); err == nil {
			t.Errorf("NewSigner(%d, %d-byte key) succeeded", tt.alg, tt.key)
		}
	}
}
