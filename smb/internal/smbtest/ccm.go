package smbtest

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// This file holds AES-CCM (RFC 3610), which [MS-SMB2] 3.1.4.3 uses through
// RFC 4309 with an 11-byte nonce and a 16-byte tag. Neither the standard
// library nor golang.org/x exports CCM, so the server carries its own,
// written from RFC 3610 alone and separate from the client's.

// ccm is CCM mode over a 128-bit block cipher (RFC 3610 2). It implements
// [cipher.AEAD].
type ccm struct {
	block     cipher.Block
	nonceSize int // 15 - L
	tagSize   int // M
}

var errCCMOpen = errors.New("smbtest: CCM message authentication failed")

// newCCM returns CCM over block with a nonce of nonceSize bytes (7 to 13,
// so that the length field L = 15 - nonceSize is 2 to 8 bytes) and a tag
// of tagSize bytes (4 to 16, even), as RFC 3610 2 allows.
func newCCM(block cipher.Block, nonceSize, tagSize int) (cipher.AEAD, error) {
	if block.BlockSize() != 16 {
		return nil, errors.New("smbtest: CCM needs a 128-bit block cipher")
	}
	if nonceSize < 7 || nonceSize > 13 {
		return nil, errors.New("smbtest: CCM nonce must be 7 to 13 bytes")
	}
	if tagSize < 4 || tagSize > 16 || tagSize%2 != 0 {
		return nil, errors.New("smbtest: CCM tag must be 4 to 16 bytes and even")
	}
	return &ccm{block: block, nonceSize: nonceSize, tagSize: tagSize}, nil
}

func (c *ccm) NonceSize() int { return c.nonceSize }

func (c *ccm) Overhead() int { return c.tagSize }

// maxLen is the largest message length the L-byte length field holds.
func (c *ccm) maxLen() uint64 {
	l := 15 - c.nonceSize
	if l >= 8 {
		return 1<<64 - 1
	}
	return 1<<(8*l) - 1
}

// Seal encrypts and authenticates plaintext and appends the ciphertext
// and the encrypted tag U to dst (RFC 3610 2.2 to 2.4). It panics on a
// nonce of the wrong size or a message longer than the length field holds,
// as [cipher.AEAD] implementations do.
func (c *ccm) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != c.nonceSize {
		panic("smbtest: CCM nonce of the wrong size")
	}
	if uint64(len(plaintext)) > c.maxLen() {
		panic("smbtest: CCM message too long for the length field")
	}
	t := c.mac(nonce, plaintext, additionalData)
	ret, out := sliceForAppend(dst, len(plaintext)+c.tagSize)
	c.ctr(nonce, out[:len(plaintext)], plaintext)
	s0 := c.keyBlock(nonce, 0)
	subtle.XORBytes(out[len(plaintext):], t[:c.tagSize], s0[:c.tagSize])
	return ret
}

// Open decrypts ciphertext, checks its tag and appends the plaintext to
// dst (RFC 3610 2.5). On failure it returns an error and writes nothing it
// keeps: the part of dst it used is cleared.
func (c *ccm) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != c.nonceSize {
		panic("smbtest: CCM nonce of the wrong size")
	}
	n := len(ciphertext) - c.tagSize
	if n < 0 || uint64(n) > c.maxLen() { //nolint:gosec // n is checked non-negative first
		return nil, errCCMOpen
	}
	u := ciphertext[n:]
	ret, out := sliceForAppend(dst, n)
	c.ctr(nonce, out, ciphertext[:n])
	t := c.mac(nonce, out, additionalData)
	s0 := c.keyBlock(nonce, 0)
	subtle.XORBytes(t[:c.tagSize], t[:c.tagSize], s0[:c.tagSize])
	if subtle.ConstantTimeCompare(t[:c.tagSize], u) != 1 {
		clear(out)
		return nil, errCCMOpen
	}
	return ret, nil
}

// mac computes the CBC-MAC T of RFC 3610 2.2 (all 16 bytes; the caller
// keeps the first M).
func (c *ccm) mac(nonce, msg, ad []byte) [16]byte {
	var b0 [16]byte
	// Flags = 64*Adata + 8*M' + L', M' = (M-2)/2, L' = L-1.
	b0[0] = byte(8*((c.tagSize-2)/2) + (14 - c.nonceSize)) //nolint:gosec // newCCM bounds both: at most 0x3F
	if len(ad) > 0 {
		b0[0] |= 0x40
	}
	copy(b0[1:], nonce)
	n := uint64(len(msg))
	for i := 15; i > c.nonceSize; i-- {
		b0[i] = byte(n)
		n >>= 8
	}
	var x [16]byte
	c.block.Encrypt(x[:], b0[:])
	if len(ad) > 0 {
		// The encoding of l(a) from the table in 2.2, then a itself, as
		// one zero-padded run of blocks.
		var enc []byte
		switch la := uint64(len(ad)); {
		case la < 0xFF00:
			enc = binary.BigEndian.AppendUint16(nil, uint16(la))
		case la < 1<<32:
			enc = binary.BigEndian.AppendUint32([]byte{0xFF, 0xFE}, uint32(la))
		default:
			enc = binary.BigEndian.AppendUint64([]byte{0xFF, 0xFF}, la)
		}
		x = c.cbc(x, append(enc, ad...))
	}
	return c.cbc(x, msg)
}

// cbc continues the CBC-MAC state x over data padded with zeros to whole
// blocks. XORing the padding into x would change nothing, so a short last
// block only covers its own bytes.
func (c *ccm) cbc(x [16]byte, data []byte) [16]byte {
	for len(data) > 0 {
		n := min(16, len(data))
		subtle.XORBytes(x[:n], x[:n], data[:n])
		c.block.Encrypt(x[:], x[:])
		data = data[n:]
	}
	return x
}

// keyBlock returns S_i = E(K, A_i) of RFC 3610 2.3: Flags = L', the nonce
// and the counter i big-endian in the last L bytes.
func (c *ccm) keyBlock(nonce []byte, i uint64) [16]byte {
	var a [16]byte
	a[0] = byte(14 - c.nonceSize) //nolint:gosec // 1 to 7, as newCCM bounds nonceSize
	copy(a[1:], nonce)
	for j := 15; j > c.nonceSize; j-- {
		a[j] = byte(i)
		i >>= 8
	}
	c.block.Encrypt(a[:], a[:])
	return a
}

// ctr XORs src with S_1, S_2, ... into dst (RFC 3610 2.3). dst and src
// may be the same slice.
func (c *ccm) ctr(nonce, dst, src []byte) {
	for i := uint64(1); len(src) > 0; i++ {
		s := c.keyBlock(nonce, i)
		n := min(16, len(src))
		subtle.XORBytes(dst[:n], src[:n], s[:n])
		dst, src = dst[n:], src[n:]
	}
}

// sliceForAppend extends in by n bytes, reusing its capacity when it can,
// and returns the whole slice and the n new bytes.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	return head, head[len(in):]
}
