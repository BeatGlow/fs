package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // test oracle for MS-NLMP's MD5-based keys
	"crypto/rc4" //nolint:gosec // test oracle for MS-NLMP's RC4
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs/internal/spnego"
)

// hexs decodes hex written with spaces, as the specifications print it.
func hexs(s string) []byte {
	return mustHex(strings.ReplaceAll(s, " ", ""))
}

// Values of MS-NLMP section 4.2.1 (Common Values) used by the NTLMv2
// example of section 4.2.4.
var (
	specUser             = "User"
	specDomain           = "Domain"
	specPassword         = "Password"
	specWorkstation      = "COMPUTER"
	specTarget           = "cifs/Server" // not in section 4.2.1; the client's MsvAvTargetName
	specRandomSessionKey = bytes.Repeat([]byte{0x55}, 16)
	specClientChallenge  = [8]byte{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}
	specServerChallenge  = hexs("01 23 45 67 89 ab cd ef")
	specPlaintext        = hexs("50 00 6c 00 61 00 69 00 6e 00 74 00 65 00 78 00 74 00") // "Plaintext" in UTF-16LE
)

// Values of MS-NLMP section 4.2.4 (NTLMv2 Authentication).
var (
	// Challenge flags, section 4.2.4: 0xe28a8233.
	v2ChallengeFlags = uint32(0xe28a8233)

	// TargetInfo of the section 4.2.4.3 CHALLENGE_MESSAGE: MsvAvNbDomainName
	// "Domain", MsvAvNbComputerName "Server", MsvAvEOL.
	v2TargetInfo = hexs("02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00" +
		"01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00 00 00 00 00")

	// Section 4.2.4.1.1, NTOWFv2("Password", "User", "Domain").
	v2NTOWF = hexs("0c 86 8a 40 3b fd 7a 93 a3 00 1e f2 2e f0 2e 3f")

	// Section 4.2.4.1.2, SessionBaseKey.
	v2SessionBaseKey = hexs("8d e4 0c ca db c1 4a 82 f1 5c b0 ad 0d e9 5c a3")

	// Section 4.2.4.1.3, temp. The specification prints it at its offsets
	// inside the section 4.2.4.3 AUTHENTICATE_MESSAGE (0x94 to 0xd8).
	v2Temp = hexs("01 01 00 00 00 00 00 00 00 00 00 00" +
		"00 00 00 00 aa aa aa aa aa aa aa aa 00 00 00 00" +
		"02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00" +
		"01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00" +
		"00 00 00 00 00 00 00 00")

	// Section 4.2.4.2.1, LMv2 response.
	v2LMResponse = hexs("86 c3 50 97 ac 9c ec 10 25 54 76 4a 57 cc cc 19 aa aa aa aa aa aa aa aa")

	// Section 4.2.4.2.2, the NTLMv2 response begins with NTProofStr.
	v2NTProofStr = hexs("68 cd 0a b8 51 e5 1c 96 aa bc 92 7b eb ef 6a 1c")

	// Section 4.2.4.2.3, EncryptedRandomSessionKey.
	v2EncryptedKey = hexs("c5 da d2 54 4f c9 79 90 94 ce 1c e9 0b c9 d0 3e")

	// Section 4.2.4.4, client sealing and signing keys.
	v2ClientSealKey = hexs("59 f6 00 97 3c c4 96 0a 25 48 0a 7c 19 6e 4c 58")
	v2ClientSignKey = hexs("47 88 dc 86 1b 47 82 f3 5d 43 fd 98 fe 1a 2d 39")

	// Section 4.2.4.4, sealed data, checksum before and after RC4, and
	// signature of the plaintext with SeqNum 0.
	v2Sealed      = hexs("54 e5 01 65 bf 19 36 dc 99 60 20 c1 81 1b 0f 06 fb 5f")
	v2Checksum    = hexs("70 35 28 51 f2 56 43 09")
	v2RC4Checksum = hexs("7f b3 8e c5 c5 5d 49 76")
	v2Signature   = hexs("01 00 00 00 7f b3 8e c5 c5 5d 49 76 00 00 00 00")
)

func TestNTLMv2Vectors(t *testing.T) {
	t.Parallel()
	check := func(name string, got, want []byte) {
		t.Helper()
		if !bytes.Equal(got, want) {
			t.Errorf("%s = % x\nwant % x", name, got, want)
		}
	}

	// Section 4.2.4.1.1. ResponseKeyNT and ResponseKeyLM are this value.
	responseKey := ntowfv2(specPassword, specUser, specDomain)
	check("NTOWFv2", responseKey, v2NTOWF)

	// Section 4.2.4.1.3, Time zero and ClientChallenge 0xaa...
	temp := ntlmv2Temp([8]byte{}, specClientChallenge, v2TargetInfo)
	check("temp", temp, v2Temp)

	// Section 4.2.4.2.2.
	ntProofStr := hmacMD5(responseKey, specServerChallenge, temp)
	check("NTProofStr", ntProofStr, v2NTProofStr)

	// Section 4.2.4.1.2.
	sessionBaseKey := hmacMD5(responseKey, ntProofStr)
	check("SessionBaseKey", sessionBaseKey, v2SessionBaseKey)

	// Section 4.2.4.2.1.
	lm := append(hmacMD5(responseKey, specServerChallenge, specClientChallenge[:]), specClientChallenge[:]...)
	check("LMv2 response", lm, v2LMResponse)

	// Section 4.2.4.2.3: KeyExchangeKey is the SessionBaseKey with NTLMv2
	// (section 3.4.5.1).
	check("EncryptedRandomSessionKey", rc4K(sessionBaseKey, specRandomSessionKey), v2EncryptedKey)

	// Section 4.2.4.4.
	sealing := sealKey(v2ChallengeFlags, specRandomSessionKey, true)
	signing := signKey(v2ChallengeFlags, specRandomSessionKey, true)
	check("client sealing key", sealing, v2ClientSealKey)
	check("client signing key", signing, v2ClientSignKey)
	check("checksum", hmacMD5(signing, []byte{0, 0, 0, 0}, specPlaintext)[:8], v2Checksum)

	handle, err := rc4.NewCipher(sealing) //nolint:gosec // test oracle
	if err != nil {
		t.Fatal(err)
	}
	sealed := make([]byte, len(specPlaintext))
	handle.XORKeyStream(sealed, specPlaintext) // SEAL, section 3.4.3
	check("sealed data", sealed, v2Sealed)
	sig := mac(handle, signing, 0, specPlaintext)
	check("RC4(checksum)", sig[4:12], v2RC4Checksum)
	check("signature", sig[:], v2Signature)
}

func TestNTLMv1ESSVectors(t *testing.T) {
	t.Parallel()
	// MS-NLMP section 4.2.3.4: extended session security, 56-bit keys and
	// no key exchange, so the ExportedSessionKey is the KeyExchangeKey of
	// section 4.2.3.1.3 and the checksum is not encrypted.
	const flags = 0x820a8233 // section 4.2.3
	exported := hexs("eb 93 42 9a 8b d9 52 f8 b8 9c 55 b8 7f 47 5e dc")
	sealing := sealKey(flags, exported, true)
	if want := hexs("04 dd 7f 01 4d 85 04 d2 65 a2 5c c8 6a 3a 7c 06"); !bytes.Equal(sealing, want) {
		t.Errorf("56-bit client sealing key = % x, want % x", sealing, want)
	}
	signing := signKey(flags, exported, true)
	if want := hexs("60 e7 99 be 5c 72 fc 92 92 2a e8 eb e9 61 fb 8d"); !bytes.Equal(signing, want) {
		t.Errorf("client signing key = % x, want % x", signing, want)
	}
	handle, err := rc4.NewCipher(sealing) //nolint:gosec // test oracle
	if err != nil {
		t.Fatal(err)
	}
	sealed := make([]byte, len(specPlaintext))
	handle.XORKeyStream(sealed, specPlaintext)
	if want := hexs("a0 23 72 f6 53 02 73 f3 aa 1e b9 01 90 ce 52 00 c9 9d"); !bytes.Equal(sealed, want) {
		t.Errorf("sealed data = % x, want % x", sealed, want)
	}
	sig := mac(nil, signing, 0, specPlaintext)
	if want := hexs("01 00 00 00 ff 2a eb 52 f6 81 79 3a 00 00 00 00"); !bytes.Equal(sig[:], want) {
		t.Errorf("signature = % x, want % x", sig, want)
	}
}

func TestSessionKeyDerivation(t *testing.T) {
	t.Parallel()
	key := specRandomSessionKey
	md5Of := func(parts ...[]byte) []byte {
		h := md5.New() //nolint:gosec // test oracle
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	clientSeal := []byte("session key to client-to-server sealing key magic constant\x00")
	serverSeal := []byte("session key to server-to-client sealing key magic constant\x00")
	serverSign := []byte("session key to server-to-client signing key magic constant\x00")
	ess := uint32(negotiateExtendedSessionSecurity)
	tests := []struct {
		name string
		got  []byte
		want []byte
	}{
		// SEALKEY (section 3.4.5.3) cuts the key to 128, 56 or 40 bits.
		{"seal 128 client", sealKey(ess|negotiate128|negotiate56, key, true), md5Of(key, clientSeal)},
		{"seal 128 server", sealKey(ess|negotiate128, key, false), md5Of(key, serverSeal)},
		{"seal 56 server", sealKey(ess|negotiate56, key, false), md5Of(key[:7], serverSeal)},
		{"seal 40 client", sealKey(ess, key, true), md5Of(key[:5], clientSeal)},
		// SIGNKEY (section 3.4.5.2): nil without extended session security.
		{"sign server", signKey(ess, key, false), md5Of(key, serverSign)},
		{"sign without ESS", signKey(negotiate128, key, true), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !bytes.Equal(tt.got, tt.want) {
				t.Errorf("key = % x, want % x", tt.got, tt.want)
			}
		})
	}
}

func TestEmptyPassword(t *testing.T) {
	t.Parallel()
	// The NT hash of the empty password is MD4(""), RFC 1320 appendix A.5:
	// 31d6cfe0d16ae931b73c59d7e0c089c0. NTOWFv2 then follows section 3.3.2.
	ntHash := hexs("31 d6 cf e0 d1 6a e9 31 b7 3c 59 d7 e0 c0 89 c0")
	want := hmacMD5(ntHash, utf16le("GUEST"))
	if got := ntowfv2("", "guest", ""); !bytes.Equal(got, want) {
		t.Errorf("ntowfv2(\"\", guest, \"\") = % x, want % x", got, want)
	}
	c := NewClient(Credentials{User: "guest"}, "WS", "")
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Continue(challengeV2); err != nil {
		t.Fatalf("guest Continue() error = %v", err)
	}
	if c.SessionKey() == nil {
		t.Error("guest login has no session key")
	}
}

func TestFiletime(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   time.Time
		want uint64
	}{
		{"FILETIME epoch", time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC), 0},
		{"before 1601", time.Date(1500, 1, 1, 0, 0, 0, 0, time.UTC), 0},
		{"Unix epoch", time.Unix(0, 0), filetimeEpoch},
		{"100 ns units", time.Unix(1, 250), filetimeEpoch + 10_000_002},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := filetime(tt.in)
			if v := binary.LittleEndian.Uint64(got[:]); v != tt.want {
				t.Errorf("filetime(%v) = %d, want %d", tt.in, v, tt.want)
			}
		})
	}
}

// v2Client returns an NTLMv2 Client with the section 4.2.1 credentials,
// a clock at FILETIME zero and randomness that yields the section 4.2.1
// ClientChallenge and then RandomSessionKey.
func v2Client(t *testing.T) *Client {
	t.Helper()
	c := NewClient(Credentials{User: specUser, Domain: specDomain, Password: specPassword}, specWorkstation, specTarget)
	c.clock = func() time.Time { return time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC) }
	c.rand = bytes.NewReader(append(specClientChallenge[:], specRandomSessionKey...))
	if _, err := c.Start(); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	return c
}

func TestPasswordNegotiate(t *testing.T) {
	t.Parallel()
	c := NewClient(Credentials{User: "u", Password: "p"}, "WS", "cifs/host")
	msg, err := c.Start()
	if err != nil {
		t.Fatal(err)
	}
	// 0x00088205 of the anonymous client plus SIGN 0x10, SEAL 0x20,
	// 128 0x20000000, KEY_EXCH 0x40000000 and 56 0x80000000.
	if got := binary.LittleEndian.Uint32(msg[12:]); got != 0xe0088235 {
		t.Errorf("NEGOTIATE flags = %#08x, want 0xe0088235", got)
	}
	if !bytes.Equal(msg[32:40], make([]byte, 8)) {
		t.Errorf("Version = % x, want zero", msg[32:40])
	}
}

func TestPasswordAuthenticate(t *testing.T) {
	t.Parallel()
	c := v2Client(t)
	msg, err := c.Continue(challengeV2)
	if err != nil {
		t.Fatalf("Continue() error = %v", err)
	}
	if c.responseKeyNT != nil {
		t.Error("response key kept after Continue")
	}

	// AUTHENTICATE_MESSAGE layout, section 2.2.1.3.
	lm, _ := authField(t, msg, 12)
	nt, _ := authField(t, msg, 20)
	domain, _ := authField(t, msg, 28)
	user, _ := authField(t, msg, 36)
	ws, _ := authField(t, msg, 44)
	key, _ := authField(t, msg, 52)
	// The section 4.2.4.3 AUTHENTICATE_MESSAGE has the same names.
	if !bytes.Equal(domain, utf16le("Domain")) || !bytes.Equal(user, utf16le("User")) || !bytes.Equal(ws, utf16le("COMPUTER")) {
		t.Errorf("Domain, User, Workstation = % x, % x, % x", domain, user, ws)
	}
	if got, want := binary.LittleEndian.Uint32(msg[60:]), uint32(passwordNegotiateFlags&0xe28a8233); got != want {
		t.Errorf("NegotiateFlags = %#08x, want %#08x", got, want)
	}

	// No MsvAvTimestamp in the challenge: the LMv2 response of section
	// 4.2.4.2.1 is sent.
	if !bytes.Equal(lm, v2LMResponse) {
		t.Errorf("LmChallengeResponse = % x, want % x", lm, v2LMResponse)
	}

	// temp is the section 4.2.4.1.3 value with the client's AV pairs
	// spliced in before MsvAvEOL: MsvAvFlags with the MIC bit,
	// MsvAvChannelBindings Z(16) and MsvAvTargetName (section 3.1.5.1.2).
	pairs := append(bytes.Clone(v2TargetInfo[:len(v2TargetInfo)-4]), encodeAVPair(avFlags, []byte{2, 0, 0, 0})...)
	pairs = append(pairs, encodeAVPair(avChannelBindings, make([]byte, 16))...)
	pairs = append(pairs, targetPair...)
	pairs = append(pairs, eolPair...)
	wantTemp := append(bytes.Clone(v2Temp[:28]), pairs...)
	wantTemp = append(wantTemp, 0, 0, 0, 0)
	if len(nt) < 16 || !bytes.Equal(nt[16:], wantTemp) {
		t.Fatalf("NTLMv2 temp = % x\nwant % x", nt[min(16, len(nt)):], wantTemp)
	}
	ntProofStr := hmacMD5(v2NTOWF, specServerChallenge, wantTemp)
	if !bytes.Equal(nt[:16], ntProofStr) {
		t.Errorf("NTProofStr = % x, want % x", nt[:16], ntProofStr)
	}

	// KeyExchangeKey = SessionBaseKey; the random key goes out under RC4.
	sessionBaseKey := hmacMD5(v2NTOWF, ntProofStr)
	if want := rc4K(sessionBaseKey, specRandomSessionKey); !bytes.Equal(key, want) {
		t.Errorf("EncryptedRandomSessionKey = % x, want % x", key, want)
	}
	if got := c.SessionKey(); !bytes.Equal(got, specRandomSessionKey) {
		t.Errorf("SessionKey() = % x, want % x", got, specRandomSessionKey)
	}

	// MIC = HMAC_MD5(ExportedSessionKey, NEGOTIATE || CHALLENGE ||
	// AUTHENTICATE with MIC zero).
	zeroed := bytes.Clone(msg)
	clear(zeroed[72:88])
	if want := hmacMD5(specRandomSessionKey, c.negotiateMsg, challengeV2, zeroed); !bytes.Equal(msg[72:88], want) {
		t.Errorf("MIC = % x, want % x", msg[72:88], want)
	}
	if _, err := c.Continue(challengeV2); err == nil {
		t.Error("second Continue() succeeded")
	}
}

// challengeWithInfo builds a CHALLENGE_MESSAGE with the section 4.2.4 flags
// (minus clear) and the given AV pairs, MsvAvEOL appended.
func challengeWithInfo(clearFlags uint32, pairs ...[]byte) []byte {
	info := append(bytes.Join(pairs, nil), eolPair...)
	return challengeMsg(v2ChallengeFlags&^clearFlags, utf16le("Server"), info)
}

var (
	nbDomain   = encodeAVPair(avNbDomainName, utf16le("Domain"))
	nbComputer = encodeAVPair(avNbComputerName, utf16le("Server"))
	targetPair = encodeAVPair(avTargetName, utf16le(specTarget))
	zeroCB     = encodeAVPair(avChannelBindings, make([]byte, 16))
	micFlags   = encodeAVPair(avFlags, []byte{2, 0, 0, 0})
)

func TestPasswordAuthenticateTargetInfo(t *testing.T) {
	t.Parallel()
	ts := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	tests := []struct {
		name      string
		challenge []byte
		wantPairs []byte // client AV pairs, MsvAvEOL included
		wantTime  []byte
		wantLMZ   bool // LmChallengeResponse is Z(24)
		noTarget  bool // the Client has an empty target name
	}{
		{
			// Section 3.1.5.1.2: Time is the server's timestamp and the
			// LM response Z(24).
			name:      "server timestamp",
			challenge: challengeWithInfo(0, nbDomain, nbComputer, encodeAVPair(avTimestamp, ts)),
			wantPairs: bytes.Join([][]byte{nbDomain, nbComputer, encodeAVPair(avTimestamp, ts), micFlags, zeroCB, targetPair, eolPair}, nil),
			wantTime:  ts,
			wantLMZ:   true,
		},
		{
			// The server's MsvAvFlags is dropped and the client sends
			// its own, the MIC bit alone; a server channel binding is
			// replaced by the client's.
			name:      "flags and channel bindings from the server",
			challenge: challengeWithInfo(0, encodeAVPair(avFlags, []byte{1, 0, 0, 0}), nbDomain, encodeAVPair(avChannelBindings, bytes.Repeat([]byte{9}, 16)), nbComputer),
			wantPairs: bytes.Join([][]byte{nbDomain, nbComputer, micFlags, zeroCB, targetPair, eolPair}, nil),
			wantTime:  make([]byte, 8),
		},
		{
			// A target name from the server is dropped and the client
			// names the server it dialed instead, so a relaying server
			// cannot have the proof name its relay target.
			name:      "target name from the server",
			challenge: challengeWithInfo(0, nbDomain, encodeAVPair(avTargetName, utf16le("cifs/victim")), nbComputer, encodeAVPair(avTargetName, nil)),
			wantPairs: bytes.Join([][]byte{nbDomain, nbComputer, micFlags, zeroCB, targetPair, eolPair}, nil),
			wantTime:  make([]byte, 8),
		},
		{
			// Without a name of its own the client sends an empty
			// MsvAvTargetName, still not the server's.
			name:      "no target name",
			challenge: challengeWithInfo(0, nbDomain, nbComputer, encodeAVPair(avTargetName, utf16le("cifs/victim"))),
			wantPairs: bytes.Join([][]byte{nbDomain, nbComputer, micFlags, zeroCB, encodeAVPair(avTargetName, nil), eolPair}, nil),
			wantTime:  make([]byte, 8),
			noTarget:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := v2Client(t)
			if tt.noTarget {
				c.targetName = nil
			}
			msg, err := c.Continue(tt.challenge)
			if err != nil {
				t.Fatalf("Continue() error = %v", err)
			}
			lm, _ := authField(t, msg, 12)
			nt, _ := authField(t, msg, 20)
			if got := bytes.Equal(lm, make([]byte, 24)); got != tt.wantLMZ {
				t.Errorf("LmChallengeResponse = % x, Z(24) = %v, want %v", lm, got, tt.wantLMZ)
			}
			if len(nt) < 48 {
				t.Fatalf("NtChallengeResponse is %d bytes", len(nt))
			}
			if got := nt[24:32]; !bytes.Equal(got, tt.wantTime) {
				t.Errorf("temp Time = % x, want % x", got, tt.wantTime)
			}
			if got := nt[44 : len(nt)-4]; !bytes.Equal(got, tt.wantPairs) {
				t.Errorf("temp AV pairs = % x\nwant % x", got, tt.wantPairs)
			}
		})
	}
}

func TestPasswordNoKeyExchange(t *testing.T) {
	t.Parallel()
	// Without KEY_EXCH the ExportedSessionKey is the KeyExchangeKey, no
	// key is sent, and MAC does not encrypt the checksum (sections 3.1.5.1.2
	// and 3.4.4.2).
	c := v2Client(t)
	msg, err := c.Continue(challengeWithInfo(negotiateKeyExch, nbDomain, nbComputer))
	if err != nil {
		t.Fatalf("Continue() error = %v", err)
	}
	nt, _ := authField(t, msg, 20)
	key, _ := authField(t, msg, 52)
	if len(key) != 0 {
		t.Errorf("EncryptedRandomSessionKey = % x, want empty", key)
	}
	// challengeMsg's ServerChallenge is 01 02 ... 08.
	ntProofStr := hmacMD5(v2NTOWF, []byte{1, 2, 3, 4, 5, 6, 7, 8}, nt[16:])
	sessionBaseKey := hmacMD5(v2NTOWF, ntProofStr)
	if got := c.SessionKey(); !bytes.Equal(got, sessionBaseKey) {
		t.Errorf("SessionKey() = % x, want SessionBaseKey % x", got, sessionBaseKey)
	}
	mic, err := c.MIC([]byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	sign := md5.Sum(append(bytes.Clone(sessionBaseKey), "session key to client-to-server signing key magic constant\x00"...)) //nolint:gosec // test oracle
	want := append([]byte{1, 0, 0, 0}, hmacMD5(sign[:], []byte{0, 0, 0, 0}, []byte("data"))[:8]...)
	want = append(want, 0, 0, 0, 0)
	if !bytes.Equal(mic, want) {
		t.Errorf("MIC() = % x, want % x", mic, want)
	}
}

// serverMIC computes the server's mechListMIC for the section 4.2.4 session
// key straight from sections 3.4.4.2 and 3.4.5, as the test's oracle.
func serverMIC(t *testing.T, exported []byte, seq uint32, data []byte) []byte {
	t.Helper()
	sign := md5.Sum(append(bytes.Clone(exported), "session key to server-to-client signing key magic constant\x00"...)) //nolint:gosec // test oracle
	seal := md5.Sum(append(bytes.Clone(exported), "session key to server-to-client sealing key magic constant\x00"...)) //nolint:gosec // test oracle
	seqBytes := binary.LittleEndian.AppendUint32(nil, seq)
	m := hmac.New(md5.New, sign[:])
	m.Write(seqBytes)
	m.Write(data)
	checksum := m.Sum(nil)[:8]
	r, err := rc4.NewCipher(seal[:]) //nolint:gosec // test oracle
	if err != nil {
		t.Fatal(err)
	}
	r.XORKeyStream(checksum, checksum)
	out := append([]byte{1, 0, 0, 0}, checksum...)
	return append(out, seqBytes...)
}

func TestMechListMIC(t *testing.T) {
	t.Parallel()
	c := v2Client(t)
	if mic, err := c.MIC([]byte("x")); mic != nil || err != nil {
		t.Errorf("MIC() before Continue = % x, %v, want nil, nil", mic, err)
	}
	if _, err := c.Continue(challengeV2); err != nil {
		t.Fatal(err)
	}
	data := []byte("mechTypes")

	// Client MIC: section 4.2.4.4's client keys, a fresh RC4 handle
	// (MS-SPNG section 3.3.5.1) and sequence numbers 0, then 1.
	for seq := range uint32(2) {
		mic, err := c.MIC(data)
		if err != nil {
			t.Fatal(err)
		}
		checksum := hmacMD5(v2ClientSignKey, binary.LittleEndian.AppendUint32(nil, seq), data)[:8]
		r, err := rc4.NewCipher(v2ClientSealKey) //nolint:gosec // test oracle
		if err != nil {
			t.Fatal(err)
		}
		r.XORKeyStream(checksum, checksum)
		want := append(append([]byte{1, 0, 0, 0}, checksum...), byte(seq), 0, 0, 0)
		if !bytes.Equal(mic, want) {
			t.Errorf("MIC() #%d = % x, want % x", seq, mic, want)
		}
	}

	good := serverMIC(t, specRandomSessionKey, 0, data)
	flipped := bytes.Clone(good)
	flipped[5] ^= 0x01
	tests := []struct {
		name string
		mic  []byte
		want error
	}{
		{"flipped bit", flipped, errBadMIC},
		{"short", good[:15], errBadMIC},
		{"empty", nil, errBadMIC},
		{"wrong sequence number", serverMIC(t, specRandomSessionKey, 1, data), errBadMIC},
		{"other data", serverMIC(t, specRandomSessionKey, 0, []byte("other")), errBadMIC},
		// Failures do not advance the sequence number, so the good MIC
		// still verifies, and then only once.
		{"good", good, nil},
		{"replayed", good, errBadMIC},
		{"next", serverMIC(t, specRandomSessionKey, 1, data), nil},
	}
	// Sequential: each case depends on the sequence number the previous
	// ones left.
	for _, tt := range tests {
		err := c.VerifyMIC(data, tt.mic)
		if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
			t.Errorf("%s: VerifyMIC() error = %v, want %v", tt.name, err, tt.want)
		}
	}
}

// errReader fails every read.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestPasswordAuthenticateErrors(t *testing.T) {
	t.Parallel()
	huge := encodeAVPair(0x7f00, make([]byte, maxMessageSize-200))
	tests := []struct {
		name      string
		challenge []byte
		rand      io.Reader
		target    string // replaces specTarget when set
		want      error
	}{
		{name: "no extended session security", challenge: challengeWithInfo(negotiateExtendedSessionSecurity, nbDomain, nbComputer), want: errUnsupported},
		{name: "no signing", challenge: challengeWithInfo(negotiateSign, nbDomain, nbComputer), want: errUnsupported},
		{name: "no NetBIOS computer name", challenge: challengeWithInfo(0, nbDomain), want: errUnsupported},
		{name: "no NetBIOS domain name", challenge: challengeWithInfo(0, nbComputer), want: errUnsupported},
		{name: "no TargetInfo", challenge: challengeMsg(v2ChallengeFlags, utf16le("Server"), nil), want: errUnsupported},
		{name: "AUTHENTICATE too large", challenge: challengeWithInfo(0, nbDomain, nbComputer, huge), want: errMalformed},
		{name: "no randomness", challenge: challengeV2, rand: errReader{}},
		{name: "randomness for the challenge only", challenge: challengeV2, rand: bytes.NewReader(make([]byte, 8))},
		{name: "target name too long", challenge: challengeV2, target: "cifs/" + strings.Repeat("a", maxTargetName)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := v2Client(t)
			if tt.rand != nil {
				c.rand = tt.rand
			}
			if tt.target != "" {
				c.targetName = encodeUTF16(tt.target)
			}
			out, err := c.Continue(tt.challenge)
			if err == nil {
				t.Fatalf("Continue() = % x, want error", out)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("Continue() error = %v, want %v", err, tt.want)
			}
			if c.SessionKey() != nil || c.responseKeyNT != nil {
				t.Error("failed Continue left a session key or response key")
			}
			if _, err := c.Continue(challengeV2); err == nil {
				t.Error("Continue() after a failure succeeded")
			}
		})
	}
}

func TestNewClientAnonymous(t *testing.T) {
	t.Parallel()
	c := NewClient(Credentials{}, "WS", "cifs/host")
	if c.password || c.negotiateFlags != anonymousNegotiateFlags {
		t.Errorf("NewClient(empty credentials) = %v with flags %#08x, want an anonymous client", c, c.negotiateFlags)
	}
}

func TestNoSecretsInStrings(t *testing.T) {
	t.Parallel()
	const password = "S3cret-Passw0rd"
	creds := Credentials{User: "alice", Domain: "CORP", Password: password}
	c := NewClient(creds, "WS", "cifs/host")
	c.rand = bytes.NewReader(append(specClientChallenge[:], specRandomSessionKey...))
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Continue(challengeV2); err != nil {
		t.Fatal(err)
	}
	verifyErr := c.VerifyMIC([]byte("d"), make([]byte, 16))
	failed := NewClient(creds, "WS", "cifs/host")
	if _, err := failed.Start(); err != nil {
		t.Fatal(err)
	}
	_, continueErr := failed.Continue(challengeWithInfo(negotiateSign, nbDomain, nbComputer))

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"Credentials %v", fmt.Sprintf("%v", creds), `CORP\alice`},
		{"Credentials %+v", fmt.Sprintf("%+v", creds), `CORP\alice`},
		{"Credentials %#v", fmt.Sprintf("%#v", creds), `ntlm.Credentials{User:"alice", Domain:"CORP", Password:<redacted>}`},
		{"Credentials without domain", Credentials{User: "guest"}.String(), "guest"},
		{"Client %v", fmt.Sprintf("%v", c), `ntlm.Client(CORP\alice)`},
		{"Client %#v", fmt.Sprintf("%#v", c), `ntlm.Client(CORP\alice)`},
		{"anonymous Client", NewAnonymous("WS").String(), "ntlm.Client(anonymous)"},
		{"VerifyMIC error", fmt.Sprint(verifyErr), errBadMIC.Error()},
		{"Continue error", fmt.Sprint(continueErr), "ntlm: server's security choices not accepted: server did not select signing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.got != tt.want {
				t.Errorf("got %q, want %q", tt.got, tt.want)
			}
			if strings.Contains(tt.got, password) || strings.Contains(tt.got, fmt.Sprintf("%x", specRandomSessionKey)) {
				t.Errorf("%q leaks a secret", tt.got)
			}
		})
	}
}

func FuzzAVPairs(f *testing.F) {
	f.Add(v2TargetInfo)
	f.Add(bytes.Join([][]byte{encodeAVPair(avFlags, []byte{1, 0, 0, 0}), nbDomain, nbComputer, encodeAVPair(avTimestamp, make([]byte, 8)), encodeAVPair(avChannelBindings, make([]byte, 16)), eolPair}, nil))
	f.Add([]byte{})
	f.Add(eolPair)
	f.Add(bytes.Join([][]byte{nbDomain, encodeAVPair(avTargetName, utf16le("cifs/victim")), nbComputer, eolPair}, nil))
	f.Fuzz(func(t *testing.T, info []byte) {
		pairs, err := parseAVPairs(info)
		if err != nil {
			return
		}
		// The client's list must parse back with one MsvAvFlags carrying
		// the MIC bit, one zero channel binding and one target name, ours.
		target := utf16le("cifs/host")
		back, err := parseAVPairs(clientAVPairs(pairs, target))
		if err != nil {
			t.Fatalf("clientAVPairs() does not parse: %v", err)
		}
		var flags, bindings, targets int
		for _, p := range back {
			switch p.ID {
			case avTargetName:
				targets++
				if !bytes.Equal(p.Value, target) {
					t.Errorf("MsvAvTargetName = % x, want % x", p.Value, target)
				}
			case avFlags:
				flags++
				if binary.LittleEndian.Uint32(p.Value)&avFlagMIC == 0 {
					t.Error("MsvAvFlags without the MIC bit")
				}
			case avChannelBindings:
				bindings++
				if !bytes.Equal(p.Value, make([]byte, 16)) {
					t.Errorf("MsvAvChannelBindings = % x", p.Value)
				}
			}
		}
		if bindings != 1 || flags < 1 || targets != 1 {
			t.Errorf("client list has %d MsvAvFlags, %d MsvAvChannelBindings and %d MsvAvTargetName", flags, bindings, targets)
		}

		// A CHALLENGE carrying the list drives a password Client to an
		// AUTHENTICATE_MESSAGE within MaxMessageSize, or a clean error.
		c := NewClient(Credentials{User: "u", Password: "p"}, "WS", "cifs/host")
		if _, err := c.Start(); err != nil {
			t.Fatal(err)
		}
		msg, err := c.Continue(challengeMsg(v2ChallengeFlags, utf16le("Server"), info))
		if err != nil {
			if c.SessionKey() != nil {
				t.Error("failed Continue left a session key")
			}
			return
		}
		if len(msg) < authenticateSize || len(msg) > maxMessageSize {
			t.Fatalf("AUTHENTICATE_MESSAGE of %d bytes", len(msg))
		}
		if len(c.SessionKey()) != 16 {
			t.Fatalf("SessionKey() is %d bytes", len(c.SessionKey()))
		}
	})
}

// derTLV encodes one DER element with a short or one-byte long-form length.
func derTLV(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	if len(body) < 0x80 {
		return append([]byte{tag, byte(len(body))}, body...) //nolint:gosec // len(body) < 0x80
	}
	return append([]byte{tag, 0x81, byte(len(body))}, body...) //nolint:gosec // test tokens stay under 256 bytes
}

var ntlmOIDDER = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}

// spnegoChallenge runs a section 4.2.4 NTLMv2 Client inside an SPNEGO
// Initiator up to the AUTHENTICATE_MESSAGE and returns the Initiator and its
// NegTokenResp.
func spnegoChallenge(t *testing.T) (*spnego.Initiator, []byte) {
	t.Helper()
	c := NewClient(Credentials{User: specUser, Domain: specDomain, Password: specPassword}, specWorkstation, specTarget)
	c.rand = bytes.NewReader(append(specClientChallenge[:], specRandomSessionKey...))
	i := spnego.NewInitiator(c)
	if _, err := i.InitToken(); err != nil {
		t.Fatal(err)
	}
	out, done, err := i.Step(derTLV(0xa1, derTLV(0x30,
		derTLV(0xa0, derTLV(0x0a, []byte{1})),
		derTLV(0xa1, ntlmOIDDER),
		derTLV(0xa2, derTLV(0x04, challengeV2)),
	)))
	if err != nil || done {
		t.Fatalf("Step(challenge) = %v, %v", done, err)
	}
	return i, out
}

func TestPasswordOverSPNEGO(t *testing.T) {
	t.Parallel()
	mechTypes := derTLV(0x30, ntlmOIDDER) // the mechListMIC input, RFC 4178 section 5

	// The reply carries the AUTHENTICATE_MESSAGE and the client's
	// mechListMIC with sequence number 0 (MS-SPNG section 3.1.5.1, note 8).
	_, out := spnegoChallenge(t)
	mic, err := clientMIC(specRandomSessionKey, 0, mechTypes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, derTLV(0xa3, derTLV(0x04, mic))) {
		t.Errorf("Step() output has no mechListMIC % x: % x", mic, out)
	}

	flipped := serverMIC(t, specRandomSessionKey, 0, mechTypes)
	flipped[11] ^= 0x80
	tests := []struct {
		name    string
		mic     []byte
		wantErr error
	}{
		{"flipped server MIC", flipped, spnego.ErrMechListMIC},
		{"good server MIC", serverMIC(t, specRandomSessionKey, 0, mechTypes), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			i, _ := spnegoChallenge(t)
			_, done, err := i.Step(derTLV(0xa1, derTLV(0x30,
				derTLV(0xa0, derTLV(0x0a, []byte{0})),
				derTLV(0xa3, derTLV(0x04, tt.mic)),
			)))
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil) != (err == nil) {
				t.Fatalf("Step(accept-completed) error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && !done {
				t.Error("Step(accept-completed) not done")
			}
		})
	}
}

// clientMIC computes the client's mechListMIC straight from
// MS-NLMP sections 3.4.4.2 and 3.4.5 with the section 4.2.4.4 client keys
// for the section 4.2.1 RandomSessionKey.
func clientMIC(exported []byte, seq uint32, data []byte) ([]byte, error) {
	if !bytes.Equal(exported, specRandomSessionKey) {
		return nil, errors.New("only the section 4.2.1 RandomSessionKey has spec keys")
	}
	seqBytes := binary.LittleEndian.AppendUint32(nil, seq)
	checksum := hmacMD5(v2ClientSignKey, seqBytes, data)[:8]
	r, err := rc4.NewCipher(v2ClientSealKey) //nolint:gosec // test oracle
	if err != nil {
		return nil, err
	}
	r.XORKeyStream(checksum, checksum)
	return append(append([]byte{1, 0, 0, 0}, checksum...), seqBytes...), nil
}

func TestClientAVPairsFlags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		info []avPair
	}{
		{"none from the server", []avPair{{ID: avTimestamp, Value: make([]byte, 8)}}},
		{"server sets the MIC bit", []avPair{{ID: avFlags, Value: []byte{avFlagMIC, 0, 0, 0}}}},
		{"server sets other bits", []avPair{{ID: avFlags, Value: []byte{0xff, 0xff, 0xff, 0xff}}}},
		{"server repeats the flags", []avPair{{ID: avFlags, Value: []byte{4, 0, 0, 0}}, {ID: avFlags, Value: []byte{8, 0, 0, 0}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			back, err := parseAVPairs(clientAVPairs(tt.info, nil))
			if err != nil {
				t.Fatal(err)
			}
			var got []uint32
			for _, p := range back {
				if p.ID == avFlags {
					got = append(got, binary.LittleEndian.Uint32(p.Value))
				}
			}
			if len(got) != 1 || got[0] != avFlagMIC {
				t.Errorf("MsvAvFlags = %#x, want only %#x", got, avFlagMIC)
			}
		})
	}
}
