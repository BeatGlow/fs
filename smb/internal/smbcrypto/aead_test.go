package smbcrypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/BeatGlow/fs/smb/internal/wire"
)

var allCiphers = []uint16{wire.CipherAES128CCM, wire.CipherAES128GCM, wire.CipherAES256CCM, wire.CipherAES256GCM}

// pair returns a client Crypter and its mirror, which holds the same keys
// the other way round, as the server would.
func pair(t *testing.T, id uint16, sid uint64) (client, server *Crypter) {
	t.Helper()
	n := cipherKeyBits(id) / 8
	enc, dec := bytes.Repeat([]byte{1}, n), bytes.Repeat([]byte{2}, n)
	c, err := NewCrypter(id, sid, enc, dec)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewCrypter(id, sid, dec, enc)
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

func TestCrypter(t *testing.T) {
	t.Parallel()
	msg := bytes.Repeat([]byte("\xfeSMB plaintext "), 40)
	for _, id := range allCiphers {
		t.Run(CipherName(id), func(t *testing.T) {
			t.Parallel()
			c, s := pair(t, id, 0x77)
			if c.Cipher() != id {
				t.Errorf("Cipher = %d", c.Cipher())
			}
			a, err := c.Seal([]byte("pre"), msg)
			if err != nil {
				t.Fatal(err)
			}
			a = a[3:]
			b, _ := c.Seal(nil, msg)
			if len(a) != wire.TransformHeaderSize+len(msg) || bytes.Contains(a, []byte("plaintext")) {
				t.Fatalf("sealed %d bytes, plaintext visible", len(a))
			}
			if bytes.Equal(a[20:36], b[20:36]) {
				t.Error("nonce repeated")
			}
			h, _ := wire.DecodeTransformHeader(a)
			if h.Flags != 1 || h.SessionID != 0x77 || int(h.OriginalMessageSize) != len(msg) {
				t.Errorf("header %+v", h)
			}
			got, err := s.Open(a)
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("Open = %v", err)
			}
			// The client cannot open its own messages: the keys differ by
			// direction.
			if _, err := c.Open(a); !errors.Is(err, errBadTransform) {
				t.Errorf("own message opened: %v", err)
			}
			for _, mut := range []struct {
				name string
				f    func([]byte) []byte
			}{
				{"ciphertext", func(m []byte) []byte { m[60] ^= 1; return m }},
				{"tag", func(m []byte) []byte { m[5] ^= 1; return m }},
				{"nonce", func(m []byte) []byte { m[20] ^= 1; return m }},
				{"session id", func(m []byte) []byte { m[44] ^= 1; return m }},
				{"flags", func(m []byte) []byte { m[42] = 2; return m }},
				{"size", func(m []byte) []byte { binary.LittleEndian.PutUint32(m[36:], 3); return m }},
				{"truncated", func(m []byte) []byte { return m[:len(m)-1] }},
				{"header only", func(m []byte) []byte { return m[:wire.TransformHeaderSize] }},
				{"short", func(m []byte) []byte { return m[:30] }},
				{"protocol", func(m []byte) []byte { m[0] = 0xFE; return m }},
			} {
				if _, err := s.Open(mut.f(bytes.Clone(a))); !errors.Is(err, errBadTransform) {
					t.Errorf("%s: Open = %v", mut.name, err)
				}
			}
		})
	}
}

func TestCrypterErrors(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		id  uint16
		key int
	}{{0, 16}, {9, 16}, {wire.CipherAES128GCM, 32}, {wire.CipherAES256CCM, 16}} {
		if _, err := NewCrypter(tt.id, 1, make([]byte, tt.key), make([]byte, tt.key)); err == nil {
			t.Errorf("NewCrypter(%d, %d-byte key) succeeded", tt.id, tt.key)
		}
	}
	if _, err := NewCrypter(wire.CipherAES128GCM, 1, make([]byte, 16), make([]byte, 32)); err == nil {
		t.Error("mismatched decryption key accepted")
	}
	c, _ := pair(t, wire.CipherAES128GCM, 1)
	c.nonce = ^uint64(0)
	if _, err := c.Seal(nil, []byte("x")); err == nil {
		t.Error("Seal after the last nonce succeeded")
	}
	if CipherName(9) == "" || cipherKeyBits(9) != 0 {
		t.Error("unknown cipher")
	}
}

func TestEncryptionKeys(t *testing.T) {
	t.Parallel()
	sk := bytes.Repeat([]byte{3}, 16)
	full := append(bytes.Clone(sk), bytes.Repeat([]byte{4}, 16)...)
	var ph PreauthHash
	ph[0] = 9
	enc, dec := EncryptionKeys(wire.Dialect300, wire.CipherAES128CCM, sk, sk, &ph)
	if !bytes.Equal(enc, KDF(sk, labelEncryption30, contextEncrypt30, 128)) || !bytes.Equal(dec, KDF(sk, labelEncryption30, contextDecrypt30, 128)) {
		t.Error("3.0 keys")
	}
	enc, dec = EncryptionKeys(wire.Dialect311, wire.CipherAES128GCM, sk, full, &ph)
	if !bytes.Equal(enc, KDF(sk, labelEncrypt311, ph[:], 128)) || !bytes.Equal(dec, KDF(sk, labelDecrypt311, ph[:], 128)) {
		t.Error("3.1.1 128-bit keys")
	}
	enc, dec = EncryptionKeys(wire.Dialect311, wire.CipherAES256GCM, sk, full, &ph)
	if len(enc) != 32 || !bytes.Equal(enc, KDF(full, labelEncrypt311, ph[:], 256)) || !bytes.Equal(dec, KDF(full, labelDecrypt311, ph[:], 256)) {
		t.Error("3.1.1 256-bit keys use the full session key")
	}
	if bytes.Equal(enc, dec) {
		t.Error("both directions share a key")
	}
}

func FuzzDecrypt(f *testing.F) {
	c, err := NewCrypter(wire.CipherAES128CCM, 5, make([]byte, 16), make([]byte, 16))
	if err != nil {
		f.Fatal(err)
	}
	sealed, _ := c.Seal(nil, []byte("\xfeSMB hello"))
	f.Add(sealed)
	f.Fuzz(func(t *testing.T, b []byte) {
		plain, err := c.Open(b)
		if err == nil && len(plain) != len(b)-wire.TransformHeaderSize {
			t.Fatalf("plaintext of %d bytes from %d", len(plain), len(b))
		}
	})
}
