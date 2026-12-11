package ccm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"testing"
)

// pattern returns n bytes that differ from block to block, so that a
// misplaced counter or chain value shows up.
func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7+i>>8) ^ seed
	}
	return b
}

// block8 stands in for a cipher with 8-byte blocks, which CCM does not
// support. New only asks for its block size.
type block8 struct{}

func (block8) BlockSize() int          { return 8 }
func (block8) Encrypt(dst, src []byte) { copy(dst, src[:8]) }
func (block8) Decrypt(dst, src []byte) { copy(dst, src[:8]) }

func TestNewErrors(t *testing.T) {
	t.Parallel()
	aesBlock, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	tests := []struct {
		name      string
		block     cipher.Block
		nonceSize int
		tagSize   int
		want      error
	}{
		{name: "8_byte_block", block: block8{}, nonceSize: 11, tagSize: 16, want: errBlockSize},
		{name: "nonce_6", block: aesBlock, nonceSize: 6, tagSize: 16, want: errNonceSize},
		{name: "nonce_14", block: aesBlock, nonceSize: 14, tagSize: 16, want: errNonceSize},
		{name: "nonce_0", block: aesBlock, nonceSize: 0, tagSize: 16, want: errNonceSize},
		{name: "tag_2", block: aesBlock, nonceSize: 11, tagSize: 2, want: errTagSize},
		{name: "tag_18", block: aesBlock, nonceSize: 11, tagSize: 18, want: errTagSize},
		{name: "tag_odd", block: aesBlock, nonceSize: 11, tagSize: 9, want: errTagSize},
		{name: "tag_0", block: aesBlock, nonceSize: 11, tagSize: 0, want: errTagSize},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			aead, err := New(tc.block, tc.nonceSize, tc.tagSize)
			if !errors.Is(err, tc.want) || aead != nil {
				t.Errorf("New(%d-byte block, %d, %d) = %v, %v, want nil, %v", tc.block.BlockSize(), tc.nonceSize, tc.tagSize, aead, err, tc.want)
			}
		})
	}
}

func TestNewSizes(t *testing.T) {
	t.Parallel()
	key := make([]byte, 16)
	for nonceSize := minNonceSize; nonceSize <= maxNonceSize; nonceSize++ {
		for tagSize := minTagSize; tagSize <= maxTagSize; tagSize += 2 {
			aead := mustNew(t, key, nonceSize, tagSize)
			if got := aead.NonceSize(); got != nonceSize {
				t.Errorf("New(aes, %d, %d).NonceSize() = %d, want %d", nonceSize, tagSize, got, nonceSize)
			}
			if got := aead.Overhead(); got != tagSize {
				t.Errorf("New(aes, %d, %d).Overhead() = %d, want %d", nonceSize, tagSize, got, tagSize)
			}
			nonce := pattern(nonceSize, 1)
			msg := pattern(100, 2)
			sealed := aead.Seal(nil, nonce, msg, []byte("aad"))
			if len(sealed) != len(msg)+tagSize {
				t.Errorf("New(aes, %d, %d).Seal: len = %d, want %d", nonceSize, tagSize, len(sealed), len(msg)+tagSize)
			}
			opened, err := aead.Open(nil, nonce, sealed, []byte("aad"))
			if err != nil || !bytes.Equal(opened, msg) {
				t.Errorf("New(aes, %d, %d).Open(Seal(msg)) = %x, %v, want %x, nil", nonceSize, tagSize, opened, err, msg)
			}
		}
	}
}

// TestRoundTrip seals and opens with the SMB parameters (nonce 11, tag 16)
// across key sizes and message and additional-data lengths, in fresh and in
// in-place buffers.
func TestRoundTrip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		keyLen int
		msgLen int
		aadLen int
	}{
		{name: "aes128_empty", keyLen: 16},
		{name: "aes256_empty", keyLen: 32},
		{name: "aes128_empty_msg", keyLen: 16, aadLen: 52},
		{name: "aes128_empty_aad", keyLen: 16, msgLen: 100},
		{name: "aes128_one_byte", keyLen: 16, msgLen: 1, aadLen: 1},
		{name: "aes128_block", keyLen: 16, msgLen: 16, aadLen: 14},
		{name: "aes128_multi_block", keyLen: 16, msgLen: 4096, aadLen: 32},
		{name: "aes256_odd_length", keyLen: 32, msgLen: 4099, aadLen: 33},
		{name: "aes128_aad_2byte_max", keyLen: 16, msgLen: 17, aadLen: 0xFEFF},
		{name: "aes128_aad_6byte_min", keyLen: 16, msgLen: 17, aadLen: 0xFF00},
		{name: "aes256_aad_large", keyLen: 32, msgLen: 31, aadLen: 0x10001},
		{name: "aes256_1MiB", keyLen: 32, msgLen: 1 << 20, aadLen: 52},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			aead := mustNew(t, pattern(tc.keyLen, 0x5A), 11, 16)
			nonce := pattern(11, 0x33)
			msg := pattern(tc.msgLen, 0x11)
			aad := pattern(tc.aadLen, 0x77)

			sealed := aead.Seal(nil, nonce, msg, aad)
			if len(sealed) != tc.msgLen+16 {
				t.Fatalf("Seal: len = %d, want %d", len(sealed), tc.msgLen+16)
			}
			if tc.msgLen >= 16 && bytes.Equal(sealed[:tc.msgLen], msg) {
				t.Errorf("Seal left the %d-byte message unencrypted", tc.msgLen)
			}
			opened, err := aead.Open(nil, nonce, sealed, aad)
			if err != nil {
				t.Fatalf("Open(Seal(%d-byte msg, %d-byte aad)) returned error: %v", tc.msgLen, tc.aadLen, err)
			}
			if !bytes.Equal(opened, msg) {
				t.Errorf("Open(Seal(%d-byte msg, %d-byte aad)) differs from the message", tc.msgLen, tc.aadLen)
			}

			// In place: dst = plaintext[:0] with room for the tag.
			buf := make([]byte, tc.msgLen, tc.msgLen+16)
			copy(buf, msg)
			inPlace := aead.Seal(buf[:0], nonce, buf, aad)
			if !bytes.Equal(inPlace, sealed) {
				t.Errorf("in-place Seal of %d bytes differs from Seal into a fresh buffer", tc.msgLen)
			}
			inPlaceOpened, err := aead.Open(inPlace[:0], nonce, inPlace, aad)
			if err != nil {
				t.Fatalf("in-place Open of %d bytes returned error: %v", tc.msgLen, err)
			}
			if !bytes.Equal(inPlaceOpened, msg) {
				t.Errorf("in-place Open of %d bytes differs from the message", tc.msgLen)
			}
		})
	}
}

func TestSealAppends(t *testing.T) {
	t.Parallel()
	aead := mustNew(t, pattern(16, 1), 11, 16)
	nonce, msg := pattern(11, 2), pattern(40, 3)
	prefix := []byte("prefix")
	want := append(bytes.Clone(prefix), aead.Seal(nil, nonce, msg, nil)...)
	got := aead.Seal(bytes.Clone(prefix), nonce, msg, nil)
	if !bytes.Equal(got, want) {
		t.Errorf("Seal(%q, ...) = %x, want %x", prefix, got, want)
	}
	opened, err := aead.Open(bytes.Clone(prefix), nonce, got[len(prefix):], nil)
	if err != nil {
		t.Fatalf("Open(%q, ...) returned error: %v", prefix, err)
	}
	if want := append(bytes.Clone(prefix), msg...); !bytes.Equal(opened, want) {
		t.Errorf("Open(%q, ...) = %x, want %x", prefix, opened, want)
	}
}

// TestTamper flips each bit of the ciphertext, tag, nonce and additional
// data in turn and checks that Open rejects every result.
func TestTamper(t *testing.T) {
	t.Parallel()
	aead := mustNew(t, pattern(16, 9), 11, 16)
	nonce, msg, aad := pattern(11, 1), pattern(37, 2), pattern(20, 3)
	sealed := aead.Seal(nil, nonce, msg, aad)

	tests := []struct {
		name  string
		field []byte // the input whose bits are flipped
	}{
		{name: "ciphertext", field: sealed[:len(msg)]},
		{name: "tag", field: sealed[len(msg):]},
		{name: "nonce", field: nonce},
		{name: "aad", field: aad},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Not parallel: the subtests flip bits in shared slices.
			for i := range len(tc.field) * 8 {
				tc.field[i/8] ^= 1 << (i % 8)
				dst := make([]byte, 0, len(msg))
				got, err := aead.Open(dst, nonce, sealed, aad)
				tc.field[i/8] ^= 1 << (i % 8)
				if !errors.Is(err, errOpen) || got != nil {
					t.Errorf("Open with bit %d of the %s flipped = %x, %v, want nil, ErrOpen", i, tc.name, got, err)
				}
				if dst = dst[:len(msg)]; !bytes.Equal(dst, make([]byte, len(msg))) {
					t.Errorf("Open with bit %d of the %s flipped left %x in dst, want zeros", i, tc.name, dst)
				}
			}
		})
	}
	// After the flips are undone the original still opens.
	if _, err := aead.Open(nil, nonce, sealed, aad); err != nil {
		t.Errorf("Open of the untampered message returned error: %v", err)
	}
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	nonce13 := pattern(13, 1)
	big := make([]byte, 1<<16+8) // message of 2^16 bytes: one more than L=2 allows
	tests := []struct {
		name       string
		nonce      []byte
		ciphertext []byte
		aad        []byte
	}{
		{name: "empty", nonce: nonce13, ciphertext: nil},
		{name: "shorter_than_tag", nonce: nonce13, ciphertext: make([]byte, 7)},
		{name: "tag_only_wrong", nonce: nonce13, ciphertext: make([]byte, 8)},
		{name: "too_long_for_L2", nonce: nonce13, ciphertext: big},
		{name: "wrong_aad", nonce: nonce13, ciphertext: make([]byte, 30), aad: []byte("x")},
	}
	aead := mustNew(t, pattern(16, 4), 13, 8)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := aead.Open(nil, tc.nonce, tc.ciphertext, tc.aad)
			if !errors.Is(err, errOpen) || got != nil {
				t.Errorf("Open(nil, %x, %d bytes, %q) = %x, %v, want nil, ErrOpen", tc.nonce, len(tc.ciphertext), tc.aad, got, err)
			}
		})
	}
}

// TestPanics checks the cipher.AEAD misuse panics: a wrong nonce length in
// Seal and Open, and a plaintext the length field cannot hold.
func TestPanics(t *testing.T) {
	t.Parallel()
	aead := mustNew(t, pattern(16, 4), 13, 8)
	tests := []struct {
		name string
		call func()
	}{
		{name: "seal_short_nonce", call: func() { aead.Seal(nil, make([]byte, 12), nil, nil) }},
		{name: "seal_long_nonce", call: func() { aead.Seal(nil, make([]byte, 14), nil, nil) }},
		{name: "open_short_nonce", call: func() { _, _ = aead.Open(nil, make([]byte, 12), make([]byte, 8), nil) }},
		{name: "seal_too_long", call: func() { aead.Seal(nil, make([]byte, 13), make([]byte, 1<<16), nil) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic", tc.name)
				}
			}()
			tc.call()
		})
	}
}

// TestMaxLength seals the longest message a 13-byte nonce allows.
func TestMaxLength(t *testing.T) {
	t.Parallel()
	aead := mustNew(t, pattern(16, 4), 13, 8)
	nonce := pattern(13, 5)
	msg := pattern(1<<16-1, 6)
	sealed := aead.Seal(nil, nonce, msg, nil)
	opened, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil || !bytes.Equal(opened, msg) {
		t.Errorf("Open(Seal(%d-byte msg)) = %d bytes, %v, want the message", len(msg), len(opened), err)
	}
}

func TestEncodeAADLength(t *testing.T) {
	t.Parallel()
	tests := []struct {
		n    uint64
		want []byte
	}{
		{n: 1, want: []byte{0x00, 0x01}},
		{n: 0xFEFF, want: []byte{0xFE, 0xFF}},
		{n: 0xFF00, want: []byte{0xFF, 0xFE, 0x00, 0x00, 0xFF, 0x00}},
		{n: 0xFFFFFFFF, want: []byte{0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF}},
		{n: 1 << 32, want: []byte{0xFF, 0xFF, 0, 0, 0, 1, 0, 0, 0, 0}},
	}
	for _, tc := range tests {
		if got := encodeAADLength(tc.n, new([10]byte)); !bytes.Equal(got, tc.want) {
			t.Errorf("encodeAADLength(%#x) = %x, want %x", tc.n, got, tc.want)
		}
	}
}

func FuzzOpen(f *testing.F) {
	f.Add([]byte("ciphertext and tag here"), []byte("aad"), []byte("msg"))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(make([]byte, 64), make([]byte, 0xFF00), make([]byte, 33))
	aead := mustNew(f, pattern(16, 8), 11, 16)
	nonce := pattern(11, 9)
	f.Fuzz(func(t *testing.T, ciphertext, aad, msg []byte) {
		// Random input must be rejected without a panic (forging a
		// 16-byte tag by chance is not a concern).
		if got, err := aead.Open(nil, nonce, ciphertext, aad); err == nil {
			t.Fatalf("Open(random %d bytes) = %x, want an error", len(ciphertext), got)
		}
		sealed := aead.Seal(nil, nonce, msg, aad)
		opened, err := aead.Open(nil, nonce, sealed, aad)
		if err != nil || !bytes.Equal(opened, msg) {
			t.Fatalf("Open(Seal(%x, aad %x)) = %x, %v, want the message", msg, aad, opened, err)
		}
	})
}

func BenchmarkSeal(b *testing.B) {
	for _, bc := range []struct {
		name   string
		keyLen int
		size   int
	}{
		{name: "aes128_64KiB", keyLen: 16, size: 64 << 10},
		{name: "aes128_1MiB", keyLen: 16, size: 1 << 20},
		{name: "aes256_64KiB", keyLen: 32, size: 64 << 10},
		{name: "aes256_1MiB", keyLen: 32, size: 1 << 20},
	} {
		b.Run(bc.name, func(b *testing.B) {
			aead := mustNew(b, pattern(bc.keyLen, 1), 11, 16)
			nonce, msg, aad := pattern(11, 2), pattern(bc.size, 3), pattern(32, 4)
			dst := make([]byte, 0, bc.size+16)
			b.SetBytes(int64(bc.size))
			b.ReportAllocs()
			for b.Loop() {
				aead.Seal(dst, nonce, msg, aad)
			}
		})
	}
}

func BenchmarkOpen(b *testing.B) {
	aead := mustNew(b, pattern(16, 1), 11, 16)
	nonce, msg, aad := pattern(11, 2), pattern(1<<20, 3), pattern(32, 4)
	sealed := aead.Seal(nil, nonce, msg, aad)
	dst := make([]byte, 0, len(msg))
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := aead.Open(dst, nonce, sealed, aad); err != nil {
			b.Fatal(err)
		}
	}
}
