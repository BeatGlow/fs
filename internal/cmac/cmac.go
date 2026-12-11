package cmac

import (
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
)

// blockSize is the only cipher block size RFC 4493 defines CMAC for, in
// bytes. It is also the size of the MAC.
const blockSize = 16

// rb is the constant R_b of RFC 4493 section 2.3 for 128-bit blocks.
const rb = 0x87

// errBlockSize reports a block cipher whose block size is not 16 bytes.
var errBlockSize = errors.New("cmac: block cipher must have 16-byte blocks")

// digest is a CMAC [hash.Hash]. It keeps the last block written back until
// more data arrives, because RFC 4493 section 2.4 treats the final block
// differently from the others.
type digest struct {
	b      cipher.Block
	k1, k2 [blockSize]byte

	x   [blockSize]byte // CBC chain value over the blocks processed so far
	buf [blockSize]byte // pending bytes, the last block seen so far
	n   int             // number of bytes in buf
}

// New returns a CMAC [hash.Hash] over the block cipher b (16-byte blocks
// only). The key is the one b was created with.
func New(b cipher.Block) (hash.Hash, error) {
	if b.BlockSize() != blockSize {
		return nil, fmt.Errorf("%w: got %d", errBlockSize, b.BlockSize())
	}
	d := &digest{b: b}
	// Subkey generation, RFC 4493 section 2.3: L = CIPH_K(0^128),
	// K1 = L << 1 (xor R_b if MSB(L) is set), K2 = K1 << 1 likewise.
	var l [blockSize]byte
	b.Encrypt(l[:], l[:])
	d.k1 = double(l)
	d.k2 = double(d.k1)
	return d, nil
}

// sum is a one-shot helper: it returns the CMAC of msg under b.
func sum(b cipher.Block, msg []byte) ([blockSize]byte, error) {
	var out [blockSize]byte
	h, err := New(b)
	if err != nil {
		return out, err
	}
	h.Write(msg) //nolint:errcheck // digest.Write never fails
	h.Sum(out[:0])
	return out, nil
}

// double multiplies v by x in GF(2^128) as RFC 4493 section 2.3 does: a
// left shift by one bit, xor R_b into the last byte when the shifted-out bit
// was set. The xor is masked by the shifted-out bit rather than branched
// on.
func double(v [blockSize]byte) [blockSize]byte {
	var out [blockSize]byte
	for i := range blockSize - 1 {
		out[i] = v[i]<<1 | v[i+1]>>7
	}
	out[blockSize-1] = v[blockSize-1]<<1 ^ (rb & -(v[0] >> 7))
	return out
}

// Size returns the MAC length, 16 bytes.
func (d *digest) Size() int { return blockSize }

// BlockSize returns the cipher block size, 16 bytes.
func (d *digest) BlockSize() int { return blockSize }

// Reset clears the message state and keeps the key.
func (d *digest) Reset() {
	clear(d.x[:])
	clear(d.buf[:])
	d.n = 0
}

// Write adds p to the message. It never returns an error.
func (d *digest) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		if d.n == blockSize {
			// A full pending block followed by more data is not the
			// last block: chain it in (RFC 4493 section 2.4, step 6).
			subtle.XORBytes(d.x[:], d.x[:], d.buf[:])
			d.b.Encrypt(d.x[:], d.x[:])
			d.n = 0
		}
		c := copy(d.buf[d.n:], p)
		d.n += c
		p = p[c:]
	}
	return written, nil
}

// Sum appends the MAC of the data written so far to in. It does not change
// the state, so writing may continue.
func (d *digest) Sum(in []byte) []byte {
	// RFC 4493 section 2.4, steps 4 and 6: a complete last block is xored
	// with K1; an incomplete or empty one is padded with 10^i and xored
	// with K2.
	var last [blockSize]byte
	copy(last[:], d.buf[:d.n])
	if d.n == blockSize {
		subtle.XORBytes(last[:], last[:], d.k1[:])
	} else {
		last[d.n] = 0x80
		subtle.XORBytes(last[:], last[:], d.k2[:])
	}
	var t [blockSize]byte
	subtle.XORBytes(t[:], d.x[:], last[:])
	d.b.Encrypt(t[:], t[:])
	return append(in, t[:]...)
}
