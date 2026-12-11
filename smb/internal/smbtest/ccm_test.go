package smbtest

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// ccmVector is one packet vector of RFC 3610 section 8.
type ccmVector struct {
	name        string
	key, nonce  []byte
	headerLen   int
	input, want []byte // the whole packet, header first
}

var (
	hexLine   = regexp.MustCompile(`^\s+(?:[0-9A-F]{2}\s*)+$`)
	inputLine = regexp.MustCompile(`Total packet length = \d+\. \[Input with (\d+) cleartext header octets\]`)
)

// rfc3610Vectors reads the packet vectors of RFC 3610 section 8 from the
// copy of the RFC in docs/.
func rfc3610Vectors(t *testing.T) []ccmVector {
	t.Helper()
	f, err := os.Open("../../../docs/rfc3610.txt")
	if err != nil {
		t.Fatalf("opening RFC 3610: %v", err)
	}
	defer func() { _ = f.Close() }()
	field := func(line, prefix string) []byte {
		b, err := hex.DecodeString(strings.Join(strings.Fields(strings.TrimPrefix(line, prefix)), ""))
		if err != nil {
			t.Fatalf("bad hex in %q: %v", line, err)
		}
		return b
	}
	var out []ccmVector
	var v *ccmVector
	state := "" // "input", "output" or ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "=============== Packet Vector #"):
			out = append(out, ccmVector{name: strings.Trim(trimmed, "= ")})
			v, state = &out[len(out)-1], ""
		case v == nil:
		case strings.HasPrefix(trimmed, "AES Key ="):
			v.key = field(trimmed, "AES Key =")
		case strings.HasPrefix(trimmed, "Nonce ="):
			v.nonce = field(trimmed, "Nonce =")
		case inputLine.MatchString(trimmed):
			n, _ := strconv.Atoi(inputLine.FindStringSubmatch(trimmed)[1])
			v.headerLen, state = n, "input"
		case strings.Contains(trimmed, "[Authenticated and Encrypted Output]"):
			state = "output"
		case strings.HasPrefix(trimmed, "CBC IV in:"):
			state = ""
		case hexLine.MatchString(line) && state == "input":
			v.input = append(v.input, field(trimmed, "")...)
		case hexLine.MatchString(line) && state == "output":
			v.want = append(v.want, field(trimmed, "")...)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCCM checks newCCM against all packet vectors of RFC 3610 section 8
// (13-byte nonces, 8- and 10-byte tags).
func TestCCM(t *testing.T) {
	t.Parallel()
	vectors := rfc3610Vectors(t)
	if len(vectors) != 24 {
		t.Fatalf("read %d RFC 3610 vectors, want 24", len(vectors))
	}
	for _, v := range vectors {
		tagSize := len(v.want) - len(v.input)
		if len(v.key) != 16 || len(v.nonce) != 13 || tagSize < 4 {
			t.Fatalf("%s: parsed key %x nonce %x tag size %d", v.name, v.key, v.nonce, tagSize)
		}
		b, err := aes.NewCipher(v.key)
		if err != nil {
			t.Fatal(err)
		}
		a, err := newCCM(b, 13, tagSize)
		if err != nil {
			t.Fatalf("%s: newCCM: %v", v.name, err)
		}
		hdr, msg := v.input[:v.headerLen], v.input[v.headerLen:]
		got := a.Seal(bytes.Clone(hdr), v.nonce, msg, hdr)
		if !bytes.Equal(got, v.want) {
			t.Errorf("%s: Seal = %x, want %x", v.name, got, v.want)
		}
		plain, err := a.Open(nil, v.nonce, v.want[v.headerLen:], hdr)
		if err != nil || !bytes.Equal(plain, msg) {
			t.Errorf("%s: Open = %x, %v; want %x", v.name, plain, err, msg)
		}
	}
}

// TestCCMSMB checks the SMB parameters (11-byte nonce, 16-byte tag, AES-128
// and AES-256), which RFC 3610 has no vectors for, against the outside
// implementation in the Python cryptography package 50.0, run as
//
//	from cryptography.hazmat.primitives.ciphers.aead import AESCCM
//	n = bytes(range(0x10, 0x1b)); aad = bytes(range(0x20, 0x40)); m = bytes(range(37))
//	AESCCM(bytes(range(0x40, 0x50)), 16).encrypt(n, m, aad).hex()  # and 0x40..0x5f
//	AESCCM(bytes(range(0x40, 0x50)), 16).encrypt(n, b"", bytes(i % 251 for i in range(0xFF00))).hex()
//	AESCCM(bytes(range(0x40, 0x50)), 16).encrypt(n, m, b"").hex()
func TestCCMSMB(t *testing.T) {
	t.Parallel()
	seq := func(from, n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(from + i) //nolint:gosec // small test values
		}
		return b
	}
	big := make([]byte, 0xFF00) // l(a) takes the six-octet encoding
	for i := range big {
		big[i] = byte(i % 251)
	}
	tests := []struct {
		name         string
		key, ad, msg []byte
		want         string
	}{
		{name: "AES-128", key: seq(0x40, 16), ad: seq(0x20, 32), msg: seq(0, 37),
			want: "f6f2ab3b04987b6fdbc0b9a829fa960e1562aa1cea619de8a0f82024901a38c31ead4738cb7e5cfbabfcebfd0fed72920a1526ad3f"},
		{name: "AES-256", key: seq(0x40, 32), ad: seq(0x20, 32), msg: seq(0, 37),
			want: "259e6f89a508b9129cd80450ba6970fd592f8609709f9f7088c8c4d9ab79ae71bc3f9e81b24ccbff9c9b840ee1ab5551be59df5714"},
		{name: "long additional data, empty message", key: seq(0x40, 16), ad: big, msg: nil,
			want: "7da6ef848cc660407ddcc7e212e8febe"},
		{name: "no additional data", key: seq(0x40, 16), msg: seq(0, 37),
			want: "f6f2ab3b04987b6fdbc0b9a829fa960e1562aa1cea619de8a0f82024901a38c31ead4738cbd5bbaef413f0d05e4df1bfaf92e48b9f"},
	}
	nonce := seq(0x10, 11)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAEAD(CipherAES128CCM, tc.key) // the cipher ID only picks CCM
			want := unhex(t, tc.want)
			if got := a.Seal(nil, nonce, tc.msg, tc.ad); !bytes.Equal(got, want) {
				t.Fatalf("Seal = %x, want %x", got, want)
			}
			plain, err := a.Open(nil, nonce, want, tc.ad)
			if err != nil || !bytes.Equal(plain, tc.msg) {
				t.Fatalf("Open = %x, %v", plain, err)
			}
			// Any flipped bit in the ciphertext, the tag or the additional
			// data fails.
			for i := range len(want) {
				bad := bytes.Clone(want)
				bad[i] ^= 1 << (i % 8)
				if _, err := a.Open(nil, nonce, bad, tc.ad); err == nil {
					t.Fatalf("Open accepted a flipped bit at %d", i)
				}
			}
			if len(tc.ad) > 0 {
				ad := bytes.Clone(tc.ad)
				ad[len(ad)-1] ^= 1
				if _, err := a.Open(nil, nonce, want, ad); err == nil {
					t.Fatal("Open accepted changed additional data")
				}
			}
			badNonce := bytes.Clone(nonce)
			badNonce[10] ^= 1
			if _, err := a.Open(nil, badNonce, want, tc.ad); err == nil {
				t.Fatal("Open accepted another nonce")
			}
			if _, err := a.Open(nil, nonce, want[:15], tc.ad); err == nil {
				t.Fatal("Open accepted a ciphertext shorter than the tag")
			}
		})
	}
}

func TestCCMInPlace(t *testing.T) {
	t.Parallel()
	a := newAEAD(CipherAES256CCM, make([]byte, 32))
	nonce := make([]byte, 11)
	msg := []byte("in place, with a prefix in dst")
	buf := make([]byte, 0, len(msg)+16+8)
	buf = append(buf, "prefix: "...)
	sealed := a.Seal(buf, nonce, msg, nil)
	if !bytes.HasPrefix(sealed, []byte("prefix: ")) || len(sealed) != 8+len(msg)+16 {
		t.Fatalf("Seal with dst = %q", sealed)
	}
	ct := bytes.Clone(sealed[8:])
	plain, err := a.Open(ct[:0], nonce, ct, nil)
	if err != nil || !bytes.Equal(plain, msg) {
		t.Fatalf("in-place Open = %q, %v", plain, err)
	}
	ct = bytes.Clone(sealed[8:])
	ct[0] ^= 1
	if _, err := a.Open(ct[:0], nonce, ct, nil); err == nil {
		t.Fatal("in-place Open accepted a flipped bit")
	}
}

func TestNewCCMParameters(t *testing.T) {
	t.Parallel()
	b, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		nonce, tag int
		ok         bool
	}{
		{nonce: 7, tag: 4, ok: true},
		{nonce: 13, tag: 16, ok: true},
		{nonce: 11, tag: 16, ok: true},
		{nonce: 6, tag: 16},
		{nonce: 14, tag: 16},
		{nonce: 11, tag: 2},
		{nonce: 11, tag: 18},
		{nonce: 11, tag: 15},
	}
	for _, tc := range tests {
		a, err := newCCM(b, tc.nonce, tc.tag)
		if (err == nil) != tc.ok {
			t.Errorf("newCCM(nonce %d, tag %d) error = %v, want ok %v", tc.nonce, tc.tag, err, tc.ok)
			continue
		}
		if err == nil && (a.NonceSize() != tc.nonce || a.Overhead() != tc.tag) {
			t.Errorf("newCCM(nonce %d, tag %d): NonceSize %d Overhead %d", tc.nonce, tc.tag, a.NonceSize(), a.Overhead())
		}
	}
	if _, err := newCCM(tripleBlock{}, 11, 16); err == nil {
		t.Error("newCCM accepted a 64-bit block cipher")
	}
	a, _ := newCCM(b, 13, 16) // L = 2: messages up to 65535 bytes
	panics := func(f func()) (p bool) {
		defer func() { p = recover() != nil }()
		f()
		return false
	}
	if !panics(func() { a.Seal(nil, make([]byte, 12), nil, nil) }) {
		t.Error("Seal with a 12-byte nonce did not panic")
	}
	if !panics(func() { _, _ = a.Open(nil, make([]byte, 12), make([]byte, 16), nil) }) {
		t.Error("Open with a 12-byte nonce did not panic")
	}
	if !panics(func() { a.Seal(nil, make([]byte, 13), make([]byte, 1<<16), nil) }) {
		t.Error("Seal of a message longer than L = 2 allows did not panic")
	}
	if _, err := a.Open(nil, make([]byte, 13), make([]byte, 1<<16+16), nil); err == nil {
		t.Error("Open of a message longer than L = 2 allows succeeded")
	}
	if a8, _ := newCCM(b, 7, 16); a8.(*ccm).maxLen() != 1<<64-1 {
		t.Error("maxLen with L = 8 is not 2^64-1")
	}
}

// tripleBlock is a stand-in cipher.Block with 8-byte blocks.
type tripleBlock struct{}

func (tripleBlock) BlockSize() int          { return 8 }
func (tripleBlock) Encrypt(dst, src []byte) { copy(dst, src) }
func (tripleBlock) Decrypt(dst, src []byte) { copy(dst, src) }
