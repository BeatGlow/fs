package cmac

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// rfcKey is the key of RFC 4493 section 4.
var rfcKey = mustHex("2b7e1516 28aed2a6 abf71588 09cf4f3c")

// rfcMessage is the longest message of RFC 4493 section 4 (Example 4); the
// other examples use its first 0, 16 and 40 bytes.
var rfcMessage = mustHex("6bc1bee2 2e409f96 e93d7e11 7393172a" +
	"ae2d8a57 1e03ac9c 9eb76fac 45af8e51" +
	"30c81c46 a35ce411 e5fbc119 1a0a52ef" +
	"f69f2445 df4f9b17 ad2b417b e66c3710")

// rfcExamples are RFC 4493 section 4, Examples 1 to 4.
var rfcExamples = []struct {
	name string
	len  int
	mac  []byte
}{
	{"Example 1: len = 0", 0, mustHex("bb1d6929 e9593728 7fa37d12 9b756746")},
	{"Example 2: len = 16", 16, mustHex("070a16b4 6b4d4144 f79bdd9d d04a287c")},
	{"Example 3: len = 40", 40, mustHex("dfa66747 de9ae630 30ca3261 1497c827")},
	{"Example 4: len = 64", 64, mustHex("51f0bebf 7e3b9d92 fc497417 79363cfe")},
}

func rfcCipher(t testing.TB) cipher.Block {
	t.Helper()
	b, err := aes.NewCipher(rfcKey)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSubkeys(t *testing.T) {
	t.Parallel()
	// RFC 4493 section 4, Subkey Generation.
	h, err := New(rfcCipher(t))
	if err != nil {
		t.Fatal(err)
	}
	d := h.(*digest)
	if want := mustHex("fbeed618 35713366 7c85e08f 7236a8de"); !bytes.Equal(d.k1[:], want) {
		t.Errorf("K1 = %x, want %x", d.k1, want)
	}
	if want := mustHex("f7ddac30 6ae266cc f90bc11e e46d513b"); !bytes.Equal(d.k2[:], want) {
		t.Errorf("K2 = %x, want %x", d.k2, want)
	}
}

func TestDouble(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []byte
		want []byte
	}{
		// RFC 4493 section 4: AES-128(key,0) has its MSB clear, K1 set.
		{"MSB clear", mustHex("7df76b0c 1ab899b3 3e42f047 b91b546f"), mustHex("fbeed618 35713366 7c85e08f 7236a8de")},
		{"MSB set", mustHex("fbeed618 35713366 7c85e08f 7236a8de"), mustHex("f7ddac30 6ae266cc f90bc11e e46d513b")},
		{"carry across bytes", mustHex("00000000 00000000 00000000 00000080"), mustHex("00000000 00000000 00000000 00000100")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := double([blockSize]byte(tt.in))
			if !bytes.Equal(got[:], tt.want) {
				t.Errorf("double(%x) = %x, want %x", tt.in, got, tt.want)
			}
		})
	}
}

func TestRFC4493(t *testing.T) {
	t.Parallel()
	for _, tt := range rfcExamples {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			msg := rfcMessage[:tt.len]
			got, err := Sum(rfcCipher(t), msg)
			if err != nil {
				t.Fatalf("Sum() error = %v", err)
			}
			if !bytes.Equal(got[:], tt.mac) {
				t.Errorf("Sum() = %x, want %x", got, tt.mac)
			}

			h, err := New(rfcCipher(t))
			if err != nil {
				t.Fatal(err)
			}
			h.Write(msg)
			if got := h.Sum(nil); !bytes.Equal(got, tt.mac) {
				t.Errorf("New().Sum() = %x, want %x", got, tt.mac)
			}
		})
	}
}

func TestStreaming(t *testing.T) {
	t.Parallel()
	for _, tt := range rfcExamples {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			msg := rfcMessage[:tt.len]
			r := rand.New(rand.NewPCG(1, uint64(tt.len))) //nolint:gosec // test chunk sizes only
			for range 50 {
				h, err := New(rfcCipher(t))
				if err != nil {
					t.Fatal(err)
				}
				var chunks []int
				for rest := msg; len(rest) > 0; {
					n := r.IntN(min(len(rest), 20) + 1) // empty writes included
					chunks = append(chunks, n)
					if w, err := h.Write(rest[:n]); err != nil || w != n {
						t.Fatalf("Write(%d bytes) = %d, %v", n, w, err)
					}
					rest = rest[n:]
				}
				if got := h.Sum(nil); !bytes.Equal(got, tt.mac) {
					t.Fatalf("chunks %v: Sum() = %x, want %x", chunks, got, tt.mac)
				}
			}
		})
	}
}

func TestSumKeepsState(t *testing.T) {
	t.Parallel()
	h, err := New(rfcCipher(t))
	if err != nil {
		t.Fatal(err)
	}
	// Sum after each prefix that is an RFC example must give that example's
	// MAC, and the next Write must continue the same message.
	prev := 0
	for _, tt := range rfcExamples {
		h.Write(rfcMessage[prev:tt.len])
		prev = tt.len
		prefix := []byte("prefix")
		got := h.Sum(prefix)
		if !bytes.Equal(got[:len(prefix)], []byte("prefix")) || !bytes.Equal(got[len(prefix):], tt.mac) {
			t.Errorf("%s: Sum(prefix) = %x, want prefix then %x", tt.name, got, tt.mac)
		}
		if again := h.Sum(nil); !bytes.Equal(again, tt.mac) {
			t.Errorf("%s: second Sum() = %x, want %x", tt.name, again, tt.mac)
		}
	}

	h.Reset()
	if got := h.Sum(nil); !bytes.Equal(got, rfcExamples[0].mac) {
		t.Errorf("Sum() after Reset = %x, want the empty-message MAC %x", got, rfcExamples[0].mac)
	}
	if h.Size() != 16 || h.BlockSize() != 16 {
		t.Errorf("Size(), BlockSize() = %d, %d, want 16, 16", h.Size(), h.BlockSize())
	}
}

func TestBlockSize(t *testing.T) {
	t.Parallel()
	var b cipher.Block = block8{}
	if h, err := New(b); !errors.Is(err, ErrBlockSize) || h != nil {
		t.Errorf("New(8-byte block) = %v, %v, want nil, ErrBlockSize", h, err)
	}
	if _, err := Sum(b, []byte("x")); !errors.Is(err, ErrBlockSize) {
		t.Errorf("Sum(8-byte block) error = %v, want ErrBlockSize", err)
	}
}

// block8 is a stand-in cipher with 8-byte blocks, like DES or Blowfish.
type block8 struct{}

func (block8) BlockSize() int          { return 8 }
func (block8) Encrypt(dst, src []byte) { copy(dst, src) }
func (block8) Decrypt(dst, src []byte) { copy(dst, src) }
