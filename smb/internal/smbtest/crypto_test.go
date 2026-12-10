package smbtest

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// unhex decodes hex with spaces and line breaks removed.
func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// TestCMAC checks cmacAES against the examples of RFC 4493 section 4.
func TestCMAC(t *testing.T) {
	t.Parallel()
	key := unhex(t, "2b7e1516 28aed2a6 abf71588 09cf4f3c")
	m := unhex(t, `6bc1bee2 2e409f96 e93d7e11 7393172a ae2d8a57 1e03ac9c 9eb76fac 45af8e51
		30c81c46 a35ce411 e5fbc119 1a0a52ef f69f2445 df4f9b17 ad2b417b e66c3710`)
	tests := []struct {
		n    int
		want string
	}{
		{n: 0, want: "bb1d6929 e9593728 7fa37d12 9b756746"},
		{n: 16, want: "070a16b4 6b4d4144 f79bdd9d d04a287c"},
		{n: 40, want: "dfa66747 de9ae630 30ca3261 1497c827"},
		{n: 64, want: "51f0bebf 7e3b9d92 fc497417 79363cfe"},
	}
	for _, tc := range tests {
		if got := cmacAES(key, m[:tc.n]); !bytes.Equal(got[:], unhex(t, tc.want)) {
			t.Errorf("AES-CMAC of %d bytes = %x, want %s", tc.n, got, tc.want)
		}
	}
	// RFC 4493 4: subkey generation.
	var l [16]byte
	copy(l[:], unhex(t, "7df76b0c 1ab899b3 3e42f047 b91b546f"))
	k1 := dbl(l)
	if want := unhex(t, "fbeed618 35713366 7c85e08f 7236a8de"); !bytes.Equal(k1[:], want) {
		t.Errorf("K1 = %x, want %x", k1, want)
	}
	if k2, want := dbl(k1), unhex(t, "f7ddac30 6ae266cc f90bc11e e46d513b"); !bytes.Equal(k2[:], want) {
		t.Errorf("K2 = %x, want %x", k2, want)
	}
}

// TestKDF checks kdf against values from an independent SP 800-108
// implementation: OpenSSL 3.5's KBKDF (mode COUNTER, mac HMAC, digest
// SHA2-256, the label as salt and the context as info, keylen 16), run as
//
//	openssl kdf -keylen 16 -kdfopt mac:HMAC -kdfopt digest:SHA2-256 \
//	  -kdfopt hexkey:000102030405060708090a0b0c0d0e0f \
//	  -kdfopt hexsalt:<label> -kdfopt hexinfo:<context> -kdfopt mode:COUNTER KBKDF
func TestKDF(t *testing.T) {
	t.Parallel()
	key := unhex(t, "000102030405060708090a0b0c0d0e0f")
	ctx64 := make([]byte, 64)
	for i := range ctx64 {
		ctx64[i] = byte(i)
	}
	tests := []struct {
		name           string
		label, context []byte
		want           string
	}{
		{name: "3.0 signing key", label: []byte("SMB2AESCMAC\x00"), context: []byte("SmbSign\x00"),
			want: "6234814cbb8ea9227440ebfeb5eacbe1"},
		{name: "3.1.1 signing key", label: []byte("SMBSigningKey\x00"), context: ctx64,
			want: "f7e5401ecc6e79ef9eab401b05004e4f"},
	}
	for _, tc := range tests {
		if got := kdf(key, tc.label, tc.context); !bytes.Equal(got, unhex(t, tc.want)) {
			t.Errorf("%s: kdf = %x, want %s", tc.name, got, tc.want)
		}
		if got := tKDF(key, string(tc.label[:len(tc.label)-1])+"\x00", string(tc.context)); !bytes.Equal(got, unhex(t, tc.want)) {
			t.Errorf("%s: test-side tKDF = %x, want %s", tc.name, got, tc.want)
		}
	}
}

// TestSignature checks the three signing algorithms on one message
// against OpenSSL 3.5 ("openssl mac" HMAC with SHA256, CMAC with
// AES-128-CBC, GMAC with AES-128-GCM and the nonce of [MS-SMB2] 3.1.4.1).
// The message is a READ request header (MessageId 5, TreeId 1, SessionId
// 0x1122334455667788, SMB2_FLAGS_SIGNED, zero signature) followed by the
// bytes 0 to 48.
func TestSignature(t *testing.T) {
	t.Parallel()
	msg := hdr(CommandRead, flagSigned, 5)
	le16.PutUint16(msg[6:], 1)
	le16.PutUint32(msg[36:], 1)
	le16.PutUint64(msg[40:], 0x1122334455667788)
	for i := range 49 {
		msg = append(msg, byte(i))
	}
	cancel := bytes.Clone(msg)
	le16.PutUint16(cancel[12:], CommandCancel)
	key := unhex(t, "0f0e0d0c0b0a09080706050403020100")
	tests := []struct {
		name       string
		alg        uint16
		msg        []byte
		fromServer bool
		want       string
	}{
		{name: "HMAC-SHA256", alg: SigningHMACSHA256, msg: msg, want: "cd533465c6abe9ec1a7a7d65380fd52a"},
		{name: "AES-CMAC", alg: SigningAESCMAC, msg: msg, want: "39c3a729259a6bcd05cf7476408f8428"},
		{name: "AES-GMAC client", alg: SigningAESGMAC, msg: msg, want: "54f43613c33b95d7cc30935bebf87ded"},
		{name: "AES-GMAC server", alg: SigningAESGMAC, msg: msg, fromServer: true, want: "72bb3a29c51d01b2a3b5a21877a9a5a0"},
		{name: "AES-GMAC cancel", alg: SigningAESGMAC, msg: cancel, want: "4a3ae4871a0654e5a5dcb58de8ecf0bf"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &signer{algorithm: tc.alg, key: key}
			want := unhex(t, tc.want)
			if got := s.signature(tc.msg, tc.fromServer); !bytes.Equal(got[:], want) {
				t.Fatalf("signature %x, want %x", got, want)
			}
			if got := tSign(tc.alg, key, tc.msg, tc.fromServer); !bytes.Equal(got, want) {
				t.Errorf("test-side signature %x, want %x", got, want)
			}
			if tc.fromServer {
				return
			}
			signed := bytes.Clone(tc.msg)
			copy(signed[48:], want)
			if !s.verify(signed) {
				t.Error("verify rejects the correct signature")
			}
			for _, bit := range []int{48*8 + 3, 63*8 + 7, 12 * 8, (len(signed) - 1) * 8} {
				bad := bytes.Clone(signed)
				bad[bit/8] ^= 1 << (bit % 8)
				if s.verify(bad) {
					t.Errorf("verify accepts the message with bit %d flipped", bit)
				}
			}
		})
	}
}

// TestNewSigner checks which key and algorithm each dialect signs with
// ([MS-SMB2] 3.1.4.1 and 3.3.5.5.3 step 7).
func TestNewSigner(t *testing.T) {
	t.Parallel()
	sk := unhex(t, "000102030405060708090a0b0c0d0e0f")
	pre := bytes.Repeat([]byte{0xa5}, 64)
	tests := []struct {
		name    string
		dialect uint16
		alg     uint16
		saw     bool
		wantAlg uint16
		wantKey []byte
	}{
		{name: "2.0.2", dialect: Dialect202, wantAlg: SigningHMACSHA256, wantKey: sk},
		{name: "2.1", dialect: Dialect210, wantAlg: SigningHMACSHA256, wantKey: sk},
		{name: "3.0", dialect: Dialect300, wantAlg: SigningAESCMAC, wantKey: unhex(t, "6234814cbb8ea9227440ebfeb5eacbe1")},
		{name: "3.0.2", dialect: Dialect302, wantAlg: SigningAESCMAC, wantKey: unhex(t, "6234814cbb8ea9227440ebfeb5eacbe1")},
		{name: "3.1.1 no context", dialect: Dialect311, alg: SigningHMACSHA256, wantAlg: SigningAESCMAC,
			wantKey: tKDF(sk, "SMBSigningKey\x00", string(pre))},
		{name: "3.1.1 GMAC", dialect: Dialect311, alg: SigningAESGMAC, saw: true, wantAlg: SigningAESGMAC,
			wantKey: tKDF(sk, "SMBSigningKey\x00", string(pre))},
	}
	for _, tc := range tests {
		s := newSigner(tc.dialect, tc.alg, tc.saw, sk, pre)
		if s.algorithm != tc.wantAlg || !bytes.Equal(s.key, tc.wantKey) {
			t.Errorf("%s: algorithm %d key %x, want %d %x", tc.name, s.algorithm, s.key, tc.wantAlg, tc.wantKey)
		}
	}
}

// NTLMv2 example of [MS-NLMP] 4.2.4 (common values in 4.2.1): user "User",
// domain "Domain", password "Password", ServerChallenge 0123456789abcdef,
// RandomSessionKey 0x55 repeated.
const (
	nlmpChallenge = `4e 54 4c 4d 53 53 50 00 02 00 00 00 0c 00 0c 00
		38 00 00 00 33 82 8a e2 01 23 45 67 89 ab cd ef
		00 00 00 00 00 00 00 00 24 00 24 00 44 00 00 00
		06 00 70 17 00 00 00 0f 53 00 65 00 72 00 76 00
		65 00 72 00 02 00 0c 00 44 00 6f 00 6d 00 61 00
		69 00 6e 00 01 00 0c 00 53 00 65 00 72 00 76 00
		65 00 72 00 00 00 00 00`
	nlmpAuthenticate = `4e 54 4c 4d 53 53 50 00 03 00 00 00 18 00 18 00
		6c 00 00 00 54 00 54 00 84 00 00 00 0c 00 0c 00
		48 00 00 00 08 00 08 00 54 00 00 00 10 00 10 00
		5c 00 00 00 10 00 10 00 d8 00 00 00 35 82 88 e2
		05 01 28 0a 00 00 00 0f 44 00 6f 00 6d 00 61 00
		69 00 6e 00 55 00 73 00 65 00 72 00 43 00 4f 00
		4d 00 50 00 55 00 54 00 45 00 52 00 86 c3 50 97
		ac 9c ec 10 25 54 76 4a 57 cc cc 19 aa aa aa aa
		aa aa aa aa 68 cd 0a b8 51 e5 1c 96 aa bc 92 7b
		eb ef 6a 1c 01 01 00 00 00 00 00 00 00 00 00 00
		00 00 00 00 aa aa aa aa aa aa aa aa 00 00 00 00
		02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00
		01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00
		00 00 00 00 00 00 00 00 c5 da d2 54 4f c9 79 90
		94 ce 1c e9 0b c9 d0 3e`
)

func TestNTLMv2Vectors(t *testing.T) {
	t.Parallel()
	// 4.2.4.1.1.
	if got, want := ntowfv2("Password", "User", "Domain"), unhex(t, "0c868a403bfd7a93a3001ef22ef02e3f"); !bytes.Equal(got, want) {
		t.Errorf("NTOWFv2 = %x, want %x", got, want)
	}
	if got, want := tNTOWFv2("Password", "User", "Domain"), unhex(t, "0c868a403bfd7a93a3001ef22ef02e3f"); !bytes.Equal(got, want) {
		t.Errorf("test-side NTOWFv2 = %x, want %x", got, want)
	}
	// 4.2.4.3: the server checks the example AUTHENTICATE_MESSAGE.
	chal := unhex(t, nlmpChallenge)
	auth := unhex(t, nlmpAuthenticate)
	x := ntlmExchange{negotiate: nil, challenge: chal}
	tests := []struct {
		name     string
		users    map[string]string
		edit     func(m []byte)
		want     uint32
		wantUser string
	}{
		{name: "example", users: map[string]string{"user": "Password"}, wantUser: "user"},
		{name: "wrong password", users: map[string]string{"User": "password"}, want: StatusLogonFailure},
		{name: "tampered NTProofStr", users: map[string]string{"User": "Password"}, edit: func(m []byte) { m[0x84] ^= 1 },
			want: StatusLogonFailure},
		{name: "tampered blob", users: map[string]string{"User": "Password"}, edit: func(m []byte) { m[0xa4] ^= 1 },
			want: StatusLogonFailure},
	}
	for _, tc := range tests {
		m := bytes.Clone(auth)
		if tc.edit != nil {
			tc.edit(m)
		}
		out := x.authenticate(m, &Options{Users: tc.users})
		if out.status != tc.want {
			t.Errorf("%s: status %#x, want %#x", tc.name, out.status, tc.want)
			continue
		}
		if tc.want != 0 {
			continue
		}
		// 4.2.4.2.3 encrypts RandomSessionKey, so ExportedSessionKey is it.
		if want := bytes.Repeat([]byte{0x55}, 16); !bytes.Equal(out.sessionKey, want) || out.user != tc.wantUser || out.micPresent {
			t.Errorf("%s: key %x user %q MIC %v", tc.name, out.sessionKey, out.user, out.micPresent)
		}
	}
	// 4.2.4.1.2: SessionBaseKey, and 4.2.4.2.3 its use as the RC4 key.
	baseKey := hmacMD5(ntowfv2("Password", "User", "Domain"), auth[0x84:0x94])
	if want := unhex(t, "8de40ccadbc14a82f15cb0ad0de95ca3"); !bytes.Equal(baseKey, want) {
		t.Errorf("SessionBaseKey = %x, want %x", baseKey, want)
	}
	if got, want := rc4K(baseKey, bytes.Repeat([]byte{0x55}, 16)), unhex(t, "c5dad2544fc9799094ce1ce90bc9d03e"); !bytes.Equal(got, want) {
		t.Errorf("EncryptedRandomSessionKey = %x, want %x", got, want)
	}
}

// TestNTLMSessionKeys checks SIGNKEY, SEALKEY and the signature checksum
// against [MS-NLMP] 4.2.4.4.
func TestNTLMSessionKeys(t *testing.T) {
	t.Parallel()
	exported := bytes.Repeat([]byte{0x55}, 16)
	const flags = ntlmKeyExch | ntlm56 | ntlm128 | ntlmExtendedSession | ntlmSign | ntlmSeal
	sealKey := ntlmSealKey(exported, flags, true)
	if want := unhex(t, "59f600973cc4960a25480a7c196e4c58"); !bytes.Equal(sealKey, want) {
		t.Errorf("client SEALKEY = %x, want %x", sealKey, want)
	}
	signKey := ntlmSignKey(exported, true)
	if want := unhex(t, "4788dc861b4782f35d43fd98fe1a2d39"); !bytes.Equal(signKey, want) {
		t.Errorf("client SIGNKEY = %x, want %x", signKey, want)
	}
	plaintext := u16le("Plaintext")
	checksum := hmacMD5(signKey, []byte{0, 0, 0, 0}, plaintext)[:8]
	if want := unhex(t, "70352851f2564309"); !bytes.Equal(checksum, want) {
		t.Errorf("checksum = %x, want %x", checksum, want)
	}
	// The example seals the message first, so the checksum is encrypted
	// with the RC4 stream that follows the 18 bytes of data.
	stream := rc4K(sealKey, append(bytes.Clone(plaintext), checksum...))
	if want := unhex(t, "54e50165bf1936dc996020c1811b0f06fb5f 7fb38ec5c55d4976"); !bytes.Equal(stream, want) {
		t.Errorf("sealed data and checksum = %x, want %x", stream, want)
	}
	// ntlmMAC uses a fresh stream: the checksum encrypted from offset 0.
	sig, ok := ntlmMAC(exported, flags, plaintext, true)
	if !ok || !bytes.Equal(sig[4:12], rc4K(sealKey, checksum)) || le16.Uint32(sig) != 1 || le16.Uint32(sig[12:]) != 0 {
		t.Errorf("ntlmMAC = %x, %v", sig, ok)
	}
	if !verifyNTLMMAC(exported, flags, plaintext, sig) {
		t.Error("verifyNTLMMAC rejects its own signature")
	}
	if got := ntlmSealKey(exported, ntlm56, false); bytes.Equal(got, ntlmSealKey(exported, ntlm128, false)) {
		t.Error("56-bit and 128-bit SEALKEY agree")
	}
	if got := ntlmSealKey(exported, 0, false); bytes.Equal(got, ntlmSealKey(exported, ntlm56, false)) {
		t.Error("40-bit and 56-bit SEALKEY agree")
	}
	// 3.4.4.3: without NEGOTIATE_SIGN the signature is the version alone.
	if sig, ok := ntlmMAC(exported, 0, plaintext, false); !ok || !bytes.Equal(sig, []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("signature without NEGOTIATE_SIGN = %x, %v", sig, ok)
	}
	if _, ok := ntlmMAC(exported, ntlmSign, plaintext, false); ok {
		t.Error("ntlmMAC signs without extended session security")
	}
}

func TestAVPairs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		list      []byte
		wantValue []byte
		wantFound bool
		wantOK    bool
	}{
		{name: "flags", list: []byte{6, 0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0}, wantValue: []byte{2, 0, 0, 0}, wantFound: true, wantOK: true},
		{name: "absent", list: []byte{1, 0, 2, 0, 'a', 0, 0, 0, 0, 0}, wantOK: true},
		{name: "no EOL", list: []byte{1, 0, 2, 0, 'a', 0}},
		{name: "overrun", list: []byte{6, 0, 9, 0, 2, 0}},
		{name: "empty", list: nil},
	}
	for _, tc := range tests {
		v, found, ok := avPairs(tc.list, avFlags)
		if !bytes.Equal(v, tc.wantValue) || found != tc.wantFound || ok != tc.wantOK {
			t.Errorf("%s: avPairs = %x %v %v", tc.name, v, found, ok)
		}
	}
}

func TestNTLMString(t *testing.T) {
	t.Parallel()
	if got := ntlmString([]byte("Caf\xe9"), 0); got != "Café" {
		t.Errorf("OEM string = %q", got)
	}
	if got := ntlmString(u16le("Café"), ntlmUnicode); got != "Café" {
		t.Errorf("Unicode string = %q", got)
	}
}
