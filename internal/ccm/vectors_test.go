package ccm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"strings"
	"testing"
)

// mustHex decodes s, which may contain spaces between bytes.
func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

// rfc3610Key1 is the AES key of packet vectors #1 to #12, rfc3610Key2 that
// of #13 to #24.
const (
	rfc3610Key1 = "C0 C1 C2 C3 C4 C5 C6 C7 C8 C9 CA CB CC CD CE CF"
	rfc3610Key2 = "D7 82 8D 13 B2 B0 BD C3 25 A7 62 36 DF 93 CC 6B"
)

// TestRFC3610Vectors checks the packet vectors of RFC 3610 section 8. Each
// packet is a cleartext header (the additional data) followed by the
// message; the output is the header, the ciphertext and the tag.
func TestRFC3610Vectors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		key       string
		nonce     string
		headerLen int
		tagSize   int
		input     string
		output    string
	}{
		{
			name: "packet01", key: rfc3610Key1, headerLen: 8, tagSize: 8,
			nonce:  "00 00 00 03 02 01 00 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E",
			output: "00 01 02 03 04 05 06 07 58 8C 97 9A 61 C6 63 D2 F0 66 D0 C2 C0 F9 89 80 6D 5F 6B 61 DA C3 84 17 E8 D1 2C FD F9 26 E0",
		},
		{
			name: "packet02", key: rfc3610Key1, headerLen: 8, tagSize: 8,
			nonce:  "00 00 00 04 03 02 01 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F",
			output: "00 01 02 03 04 05 06 07 72 C9 1A 36 E1 35 F8 CF 29 1C A8 94 08 5C 87 E3 CC 15 C4 39 C9 E4 3A 3B A0 91 D5 6E 10 40 09 16",
		},
		{
			name: "packet03", key: rfc3610Key1, headerLen: 8, tagSize: 8,
			nonce:  "00 00 00 05 04 03 02 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20",
			output: "00 01 02 03 04 05 06 07 51 B1 E5 F4 4A 19 7D 1D A4 6B 0F 8E 2D 28 2A E8 71 E8 38 BB 64 DA 85 96 57 4A DA A7 6F BD 9F B0 C5",
		},
		{
			name: "packet04", key: rfc3610Key1, headerLen: 12, tagSize: 8,
			nonce:  "00 00 00 06 05 04 03 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E",
			output: "00 01 02 03 04 05 06 07 08 09 0A 0B A2 8C 68 65 93 9A 9A 79 FA AA 5C 4C 2A 9D 4A 91 CD AC 8C 96 C8 61 B9 C9 E6 1E F1",
		},
		{
			name: "packet05", key: rfc3610Key1, headerLen: 12, tagSize: 8,
			nonce:  "00 00 00 07 06 05 04 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F",
			output: "00 01 02 03 04 05 06 07 08 09 0A 0B DC F1 FB 7B 5D 9E 23 FB 9D 4E 13 12 53 65 8A D8 6E BD CA 3E 51 E8 3F 07 7D 9C 2D 93",
		},
		{
			name: "packet06", key: rfc3610Key1, headerLen: 12, tagSize: 8,
			nonce:  "00 00 00 08 07 06 05 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20",
			output: "00 01 02 03 04 05 06 07 08 09 0A 0B 6F C1 B0 11 F0 06 56 8B 51 71 A4 2D 95 3D 46 9B 25 70 A4 BD 87 40 5A 04 43 AC 91 CB 94",
		},
		{
			name: "packet07", key: rfc3610Key1, headerLen: 8, tagSize: 10,
			nonce:  "00 00 00 09 08 07 06 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E",
			output: "00 01 02 03 04 05 06 07 01 35 D1 B2 C9 5F 41 D5 D1 D4 FE C1 85 D1 66 B8 09 4E 99 9D FE D9 6C 04 8C 56 60 2C 97 AC BB 74 90",
		},
		{
			name: "packet08", key: rfc3610Key1, headerLen: 8, tagSize: 10,
			nonce:  "00 00 00 0A 09 08 07 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F",
			output: "00 01 02 03 04 05 06 07 7B 75 39 9A C0 83 1D D2 F0 BB D7 58 79 A2 FD 8F 6C AE 6B 6C D9 B7 DB 24 C1 7B 44 33 F4 34 96 3F 34 B4",
		},
		{
			name: "packet09", key: rfc3610Key1, headerLen: 8, tagSize: 10,
			nonce:  "00 00 00 0B 0A 09 08 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20",
			output: "00 01 02 03 04 05 06 07 82 53 1A 60 CC 24 94 5A 4B 82 79 18 1A B5 C8 4D F2 1C E7 F9 B7 3F 42 E1 97 EA 9C 07 E5 6B 5E B1 7E 5F 4E",
		},
		{
			name: "packet10", key: rfc3610Key1, headerLen: 12, tagSize: 10,
			nonce:  "00 00 00 0C 0B 0A 09 A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E",
			output: "00 01 02 03 04 05 06 07 08 09 0A 0B 07 34 25 94 15 77 85 15 2B 07 40 98 33 0A BB 14 1B 94 7B 56 6A A9 40 6B 4D 99 99 88 DD",
		},
		{
			name: "packet11", key: rfc3610Key1, headerLen: 12, tagSize: 10,
			nonce:  "00 00 00 0D 0C 0B 0A A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F",
			output: "00 01 02 03 04 05 06 07 08 09 0A 0B 67 6B B2 03 80 B0 E3 01 E8 AB 79 59 0A 39 6D A7 8B 83 49 34 F5 3A A2 E9 10 7A 8B 6C 02 2C",
		},
		{
			name: "packet12", key: rfc3610Key1, headerLen: 12, tagSize: 10,
			nonce:  "00 00 00 0E 0D 0C 0B A0 A1 A2 A3 A4 A5",
			input:  "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20",
			output: "00 01 02 03 04 05 06 07 08 09 0A 0B C0 FF A0 D6 F0 5B DB 67 F2 4D 43 A4 33 8D 2A A4 BE D7 B2 0E 43 CD 1A A3 16 62 E7 AD 65 D6 DB",
		},
		{
			name: "packet13", key: rfc3610Key2, headerLen: 8, tagSize: 8,
			nonce:  "00 41 2B 4E A9 CD BE 3C 96 96 76 6C FA",
			input:  "0B E1 A8 8B AC E0 18 B1 08 E8 CF 97 D8 20 EA 25 84 60 E9 6A D9 CF 52 89 05 4D 89 5C EA C4 7C",
			output: "0B E1 A8 8B AC E0 18 B1 4C B9 7F 86 A2 A4 68 9A 87 79 47 AB 80 91 EF 53 86 A6 FF BD D0 80 F8 E7 8C F7 CB 0C DD D7 B3",
		},
		{
			name: "packet14", key: rfc3610Key2, headerLen: 8, tagSize: 8,
			nonce:  "00 33 56 8E F7 B2 63 3C 96 96 76 6C FA",
			input:  "63 01 8F 76 DC 8A 1B CB 90 20 EA 6F 91 BD D8 5A FA 00 39 BA 4B AF F9 BF B7 9C 70 28 94 9C D0 EC",
			output: "63 01 8F 76 DC 8A 1B CB 4C CB 1E 7C A9 81 BE FA A0 72 6C 55 D3 78 06 12 98 C8 5C 92 81 4A BC 33 C5 2E E8 1D 7D 77 C0 8A",
		},
		{
			name: "packet15", key: rfc3610Key2, headerLen: 8, tagSize: 8,
			nonce:  "00 10 3F E4 13 36 71 3C 96 96 76 6C FA",
			input:  "AA 6C FA 36 CA E8 6B 40 B9 16 E0 EA CC 1C 00 D7 DC EC 68 EC 0B 3B BB 1A 02 DE 8A 2D 1A A3 46 13 2E",
			output: "AA 6C FA 36 CA E8 6B 40 B1 D2 3A 22 20 DD C0 AC 90 0D 9A A0 3C 61 FC F4 A5 59 A4 41 77 67 08 97 08 A7 76 79 6E DB 72 35 06",
		},
		{
			name: "packet16", key: rfc3610Key2, headerLen: 12, tagSize: 8,
			nonce:  "00 76 4C 63 B8 05 8E 3C 96 96 76 6C FA",
			input:  "D0 D0 73 5C 53 1E 1B EC F0 49 C2 44 12 DA AC 56 30 EF A5 39 6F 77 0C E1 A6 6B 21 F7 B2 10 1C",
			output: "D0 D0 73 5C 53 1E 1B EC F0 49 C2 44 14 D2 53 C3 96 7B 70 60 9B 7C BB 7C 49 91 60 28 32 45 26 9A 6F 49 97 5B CA DE AF",
		},
		{
			name: "packet17", key: rfc3610Key2, headerLen: 12, tagSize: 8,
			nonce:  "00 F8 B6 78 09 4E 3B 3C 96 96 76 6C FA",
			input:  "77 B6 0F 01 1C 03 E1 52 58 99 BC AE E8 8B 6A 46 C7 8D 63 E5 2E B8 C5 46 EF B5 DE 6F 75 E9 CC 0D",
			output: "77 B6 0F 01 1C 03 E1 52 58 99 BC AE 55 45 FF 1A 08 5E E2 EF BF 52 B2 E0 4B EE 1E 23 36 C7 3E 3F 76 2C 0C 77 44 FE 7E 3C",
		},
		{
			name: "packet18", key: rfc3610Key2, headerLen: 12, tagSize: 8,
			nonce:  "00 D5 60 91 2D 3F 70 3C 96 96 76 6C FA",
			input:  "CD 90 44 D2 B7 1F DB 81 20 EA 60 C0 64 35 AC BA FB 11 A8 2E 2F 07 1D 7C A4 A5 EB D9 3A 80 3B A8 7F",
			output: "CD 90 44 D2 B7 1F DB 81 20 EA 60 C0 00 97 69 EC AB DF 48 62 55 94 C5 92 51 E6 03 57 22 67 5E 04 C8 47 09 9E 5A E0 70 45 51",
		},
		{
			name: "packet19", key: rfc3610Key2, headerLen: 8, tagSize: 10,
			nonce:  "00 42 FF F8 F1 95 1C 3C 96 96 76 6C FA",
			input:  "D8 5B C7 E6 9F 94 4F B8 8A 19 B9 50 BC F7 1A 01 8E 5E 67 01 C9 17 87 65 98 09 D6 7D BE DD 18",
			output: "D8 5B C7 E6 9F 94 4F B8 BC 21 8D AA 94 74 27 B6 DB 38 6A 99 AC 1A EF 23 AD E0 B5 29 39 CB 6A 63 7C F9 BE C2 40 88 97 C6 BA",
		},
		{
			name: "packet20", key: rfc3610Key2, headerLen: 8, tagSize: 10,
			nonce:  "00 92 0F 40 E5 6C DC 3C 96 96 76 6C FA",
			input:  "74 A0 EB C9 06 9F 5B 37 17 61 43 3C 37 C5 A3 5F C1 F3 9F 40 63 02 EB 90 7C 61 63 BE 38 C9 84 37",
			output: "74 A0 EB C9 06 9F 5B 37 58 10 E6 FD 25 87 40 22 E8 03 61 A4 78 E3 E9 CF 48 4A B0 4F 44 7E FF F6 F0 A4 77 CC 2F C9 BF 54 89 44",
		},
		{
			name: "packet21", key: rfc3610Key2, headerLen: 8, tagSize: 10,
			nonce:  "00 27 CA 0C 71 20 BC 3C 96 96 76 6C FA",
			input:  "44 A3 AA 3A AE 64 75 CA A4 34 A8 E5 85 00 C6 E4 15 30 53 88 62 D6 86 EA 9E 81 30 1B 5A E4 22 6B FA",
			output: "44 A3 AA 3A AE 64 75 CA F2 BE ED 7B C5 09 8E 83 FE B5 B3 16 08 F8 E2 9C 38 81 9A 89 C8 E7 76 F1 54 4D 41 51 A4 ED 3A 8B 87 B9 CE",
		},
		{
			name: "packet22", key: rfc3610Key2, headerLen: 12, tagSize: 10,
			nonce:  "00 5B 8C CB CD 9A F8 3C 96 96 76 6C FA",
			input:  "EC 46 BB 63 B0 25 20 C3 3C 49 FD 70 B9 6B 49 E2 1D 62 17 41 63 28 75 DB 7F 6C 92 43 D2 D7 C2",
			output: "EC 46 BB 63 B0 25 20 C3 3C 49 FD 70 31 D7 50 A0 9D A3 ED 7F DD D4 9A 20 32 AA BF 17 EC 8E BF 7D 22 C8 08 8C 66 6B E5 C1 97",
		},
		{
			name: "packet23", key: rfc3610Key2, headerLen: 12, tagSize: 10,
			nonce:  "00 3E BE 94 04 4B 9A 3C 96 96 76 6C FA",
			input:  "47 A6 5A C7 8B 3D 59 42 27 E8 5E 71 E2 FC FB B8 80 44 2C 73 1B F9 51 67 C8 FF D7 89 5E 33 70 76",
			output: "47 A6 5A C7 8B 3D 59 42 27 E8 5E 71 E8 82 F1 DB D3 8C E3 ED A7 C2 3F 04 DD 65 07 1E B4 13 42 AC DF 7E 00 DC CE C7 AE 52 98 7D",
		},
		{
			name: "packet24", key: rfc3610Key2, headerLen: 12, tagSize: 10,
			nonce:  "00 8D 49 3B 30 AE 8B 3C 96 96 76 6C FA",
			input:  "6E 37 A6 EF 54 6D 95 5D 34 AB 60 59 AB F2 1C 0B 02 FE B8 8F 85 6D F4 A3 73 81 BC E3 CC 12 85 17 D4",
			output: "6E 37 A6 EF 54 6D 95 5D 34 AB 60 59 F3 29 05 B8 8A 64 1B 04 B9 C9 FF B5 8C C3 90 90 0F 3D A1 2A B1 6D CE 9E 82 EF A1 6D A6 20 59",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key, nonce := mustHex(t, tc.key), mustHex(t, tc.nonce)
			input, output := mustHex(t, tc.input), mustHex(t, tc.output)
			aead := mustNew(t, key, len(nonce), tc.tagSize)
			header, msg := input[:tc.headerLen], input[tc.headerLen:]

			// Seal appending to the header yields the whole packet.
			got := aead.Seal(bytes.Clone(header), nonce, msg, header)
			if !bytes.Equal(got, output) {
				t.Errorf("Seal(%x, %x, %x, %x) =\n%x\nwant\n%x", header, nonce, msg, header, got, output)
			}
			opened, err := aead.Open(nil, nonce, output[tc.headerLen:], header)
			if err != nil {
				t.Fatalf("Open(nil, %x, %x, %x) returned error: %v", nonce, output[tc.headerLen:], header, err)
			}
			if !bytes.Equal(opened, msg) {
				t.Errorf("Open(nil, %x, %x, %x) = %x, want %x", nonce, output[tc.headerLen:], header, opened, msg)
			}
		})
	}
}

// TestSP80038CVectors checks the examples of NIST SP 800-38C appendix C,
// which cover other nonce and tag sizes, and (C.4) additional data long
// enough for the 6-byte length encoding.
func TestSP80038CVectors(t *testing.T) {
	t.Parallel()
	c4aad := make([]byte, 65536)
	for i := range c4aad {
		c4aad[i] = byte(i)
	}
	tests := []struct {
		name    string
		nonce   string
		aad     []byte
		msg     string
		tagSize int
		want    string
	}{
		{
			name:    "C1",
			nonce:   "10111213141516",
			aad:     mustHex(t, "0001020304050607"),
			msg:     "20212223",
			tagSize: 4,
			want:    "7162015b4dac255d",
		},
		{
			name:    "C2",
			nonce:   "1011121314151617",
			aad:     mustHex(t, "000102030405060708090a0b0c0d0e0f"),
			msg:     "202122232425262728292a2b2c2d2e2f",
			tagSize: 6,
			want:    "d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd",
		},
		{
			name:    "C3",
			nonce:   "101112131415161718191a1b",
			aad:     mustHex(t, "000102030405060708090a0b0c0d0e0f10111213"),
			msg:     "202122232425262728292a2b2c2d2e2f3031323334353637",
			tagSize: 8,
			want:    "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951",
		},
		{
			name:    "C4",
			nonce:   "101112131415161718191a1b1c",
			aad:     c4aad,
			msg:     "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
			tagSize: 14,
			want:    "69915dad1e84c6376a68c2967e4dab615ae0fd1faec44cc484828529463ccf72b4ac6bec93e8598e7f0dadbcea5b",
		},
	}
	key := mustHex(t, "404142434445464748494a4b4c4d4e4f")
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			nonce, msg, want := mustHex(t, tc.nonce), mustHex(t, tc.msg), mustHex(t, tc.want)
			aead := mustNew(t, key, len(nonce), tc.tagSize)
			got := aead.Seal(nil, nonce, msg, tc.aad)
			if !bytes.Equal(got, want) {
				t.Errorf("Seal(nil, %x, %x, %d-byte aad) =\n%x\nwant\n%x", nonce, msg, len(tc.aad), got, want)
			}
			opened, err := aead.Open(nil, nonce, want, tc.aad)
			if err != nil {
				t.Fatalf("Open(nil, %x, %x, %d-byte aad) returned error: %v", nonce, want, len(tc.aad), err)
			}
			if !bytes.Equal(opened, msg) {
				t.Errorf("Open(nil, %x, %x, %d-byte aad) = %x, want %x", nonce, want, len(tc.aad), opened, msg)
			}
		})
	}
}

// mustNew returns CCM over AES with key.
func mustNew(t testing.TB, key []byte, nonceSize, tagSize int) cipher.AEAD {
	t.Helper()
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := New(b, nonceSize, tagSize)
	if err != nil {
		t.Fatalf("New(aes, %d, %d): %v", nonceSize, tagSize, err)
	}
	return aead
}
