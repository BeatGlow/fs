package ccm

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// blockSize is the only cipher block size RFC 3610 defines CCM for, in
// bytes.
const blockSize = 16

// Nonce and tag size limits from RFC 3610 section 2: the length field L
// takes 2 to 8 bytes and the nonce the other 15-L, and the tag M is an even
// number of bytes from 4 to 16.
const (
	minNonceSize = 7
	maxNonceSize = 13
	minTagSize   = 4
	maxTagSize   = 16
)

var (
	// errBlockSize reports a block cipher whose block size is not 16 bytes.
	errBlockSize = errors.New("ccm: block cipher must have 16-byte blocks")

	// errNonceSize reports a nonce size outside 7 to 13 bytes.
	errNonceSize = errors.New("ccm: nonce size must be 7 to 13 bytes")

	// errTagSize reports a tag size that is odd or outside 4 to 16 bytes.
	errTagSize = errors.New("ccm: tag size must be 4, 6, 8, 10, 12, 14 or 16 bytes")

	// errOpen is returned by Open for every failure: a ciphertext shorter
	// than the tag or longer than the length field allows, or a tag that
	// does not match.
	errOpen = errors.New("ccm: message authentication failed")
)

// ccm is a [cipher.AEAD] for one block cipher, nonce size and tag size. It
// holds no mutable state, so it is safe for concurrent use whenever the
// block cipher is, as [crypto/aes] ciphers are.
type ccm struct {
	b         cipher.Block
	nonceSize int
	tagSize   int
	maxLen    uint64 // largest message length the L-byte length field can hold
}

// New returns CCM mode (RFC 3610) over b, a cipher with 16-byte blocks such
// as AES, as a [cipher.AEAD] with the given nonce size (7 to 13 bytes) and tag
// size (4, 6, 8, 10, 12, 14 or 16 bytes). The key is the one b was created
// with. SMB 3.x uses a nonce size of 11 and a tag size of 16.
//
// The length field takes the 15-nonceSize bytes the nonce leaves free, so
// the nonce size caps the message length: 64 KiB - 1 for a 13-byte nonce,
// 4 GiB - 1 for an 11-byte one.
//
// New returns an error wrapping ErrBlockSize, ErrNonceSize or ErrTagSize
// for an unsupported cipher or size.
func New(b cipher.Block, nonceSize, tagSize int) (cipher.AEAD, error) {
	if b.BlockSize() != blockSize {
		return nil, fmt.Errorf("%w: got %d", errBlockSize, b.BlockSize())
	}
	if nonceSize < minNonceSize || nonceSize > maxNonceSize {
		return nil, fmt.Errorf("%w: got %d", errNonceSize, nonceSize)
	}
	if tagSize < minTagSize || tagSize > maxTagSize || tagSize%2 != 0 {
		return nil, fmt.Errorf("%w: got %d", errTagSize, tagSize)
	}
	maxLen := uint64(math.MaxUint64)
	if l := 15 - nonceSize; l < 8 {
		maxLen = 1<<(8*l) - 1
	}
	return &ccm{b: b, nonceSize: nonceSize, tagSize: tagSize, maxLen: maxLen}, nil
}

// NonceSize returns the nonce size given to [New].
func (c *ccm) NonceSize() int { return c.nonceSize }

// Overhead returns the tag size given to [New].
func (c *ccm) Overhead() int { return c.tagSize }

// Seal encrypts and authenticates plaintext, authenticates additionalData
// and appends the ciphertext and tag to dst. As [cipher.AEAD] requires, dst
// and plaintext must overlap exactly or not at all; Seal cannot detect a
// partial overlap without package unsafe, so it does not check.
//
// Seal panics if the nonce has the wrong length or plaintext is longer than
// the length field allows, as [crypto/cipher]'s GCM does.
func (c *ccm) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != c.nonceSize {
		panic("ccm: incorrect nonce length given to CCM")
	}
	if uint64(len(plaintext)) > c.maxLen {
		panic("ccm: message too large for CCM")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+c.tagSize)

	// RFC 3610 section 2.2: the tag T is computed over the plaintext, so
	// take it before encrypting overwrites plaintext in an in-place Seal.
	tag := c.mac(nonce, plaintext, additionalData)
	s0 := c.crypt(nonce, out[:len(plaintext)], plaintext)
	subtle.XORBytes(out[len(plaintext):], tag[:c.tagSize], s0[:c.tagSize])
	return ret
}

// Open authenticates additionalData and ciphertext (encrypted message then
// tag), decrypts the message and appends it to dst. On failure it returns
// nil and ErrOpen, and zeroes the bytes it may have written past len(dst),
// so no unauthenticated plaintext is released. As [cipher.AEAD] requires,
// dst and ciphertext must overlap exactly or not at all.
//
// Open panics if the nonce has the wrong length.
func (c *ccm) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != c.nonceSize {
		panic("ccm: incorrect nonce length given to CCM")
	}
	if len(ciphertext) < c.tagSize {
		return nil, errOpen
	}
	n := len(ciphertext) - c.tagSize
	if uint64(n) > c.maxLen { //nolint:gosec // n >= 0: ciphertext holds at least the tag
		return nil, errOpen
	}
	// Copy the received tag before decrypting, so a caller's dst that
	// overlaps it cannot change the value compared below.
	var received [blockSize]byte
	copy(received[:], ciphertext[n:])

	ret, out := sliceForAppend(dst, n)
	s0 := c.crypt(nonce, out, ciphertext[:n])
	tag := c.mac(nonce, out, additionalData)
	subtle.XORBytes(tag[:c.tagSize], tag[:c.tagSize], s0[:c.tagSize])
	if subtle.ConstantTimeCompare(tag[:c.tagSize], received[:c.tagSize]) != 1 {
		clear(out)
		return nil, errOpen
	}
	return ret, nil
}

// crypt runs the counter-mode part of RFC 3610 section 2.3 over src into
// dst and returns the key stream block S_0 that encrypts the tag.
//
// The counter block A_i is a flags byte (L-1), the nonce, then i in the
// last L bytes. The length check in Seal and Open keeps i below 2^(8L), so
// the 128-bit big-endian increment of [cipher.NewCTR] never carries out of
// the counter field and matches the RFC layout. NewCTR also gets the
// stdlib's assembly AES-CTR path when b comes from [crypto/aes].
func (c *ccm) crypt(nonce, dst, src []byte) [blockSize]byte {
	var a [blockSize]byte
	a[0] = byte(15 - c.nonceSize - 1) //nolint:gosec // New limits nonceSize to 7..13
	copy(a[1:], nonce)
	var s0 [blockSize]byte
	c.b.Encrypt(s0[:], a[:])
	if len(src) > 0 {
		a[blockSize-1] = 1
		cipher.NewCTR(c.b, a[:]).XORKeyStream(dst, src)
	}
	return s0
}

// mac returns the CBC-MAC value of RFC 3610 section 2.2 over block B_0, the
// encoded additional data and the message, each padded to whole blocks
// with zeros. The caller truncates it to the tag size.
func (c *ccm) mac(nonce, msg, aad []byte) [blockSize]byte {
	l := 15 - c.nonceSize
	m := cbcMAC{b: c.b}

	// B_0: flags (Adata, M' = (M-2)/2, L' = L-1), nonce, l(m) in L bytes.
	flags := byte((c.tagSize-2)/2)<<3 | byte(l-1) //nolint:gosec // New limits both sizes to small ranges
	if len(aad) > 0 {
		flags |= 0x40
	}
	var b0 [blockSize]byte
	b0[0] = flags
	copy(b0[1:], nonce)
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(msg)))
	copy(b0[1+c.nonceSize:], size[8-l:])
	m.write(b0[:])

	if len(aad) > 0 {
		m.write(encodeAADLength(uint64(len(aad)), new([10]byte)))
		m.write(aad)
		m.pad()
	}
	m.write(msg)
	m.pad()
	return m.x
}

// encodeAADLength returns the length prefix of the additional data from
// RFC 3610 section 2.2, written into buf: 2 bytes below 2^16-2^8, 0xFF 0xFE
// and 4 bytes below 2^32, else 0xFF 0xFF and 8 bytes.
func encodeAADLength(n uint64, buf *[10]byte) []byte {
	switch {
	case n < 1<<16-1<<8:
		binary.BigEndian.PutUint16(buf[:], uint16(n))
		return buf[:2]
	case n < 1<<32:
		buf[0], buf[1] = 0xFF, 0xFE
		binary.BigEndian.PutUint32(buf[2:], uint32(n))
		return buf[:6]
	default:
		buf[0], buf[1] = 0xFF, 0xFF
		binary.BigEndian.PutUint64(buf[2:], n)
		return buf[:10]
	}
}

// cbcMAC is a CBC-MAC with a zero IV over b. Bytes are xored into x as
// they arrive and x is encrypted each time a block fills up.
type cbcMAC struct {
	b cipher.Block
	x [blockSize]byte // chain value, with a partial block xored in
	n int             // bytes of the current block already xored into x
}

// write adds p to the MAC input.
func (m *cbcMAC) write(p []byte) {
	for len(p) > 0 {
		if m.n == 0 && len(p) >= blockSize {
			subtle.XORBytes(m.x[:], m.x[:], p[:blockSize])
			m.b.Encrypt(m.x[:], m.x[:])
			p = p[blockSize:]
			continue
		}
		k := subtle.XORBytes(m.x[m.n:], m.x[m.n:], p)
		m.n += k
		p = p[k:]
		if m.n == blockSize {
			m.b.Encrypt(m.x[:], m.x[:])
			m.n = 0
		}
	}
}

// pad completes a partial block with zero bytes, which leave x unchanged,
// and encrypts it.
func (m *cbcMAC) pad() {
	if m.n > 0 {
		m.b.Encrypt(m.x[:], m.x[:])
		m.n = 0
	}
}

// sliceForAppend extends in by n bytes. It returns the whole extended slice
// and the n new bytes, reusing in's capacity when there is enough.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return head, tail
}
