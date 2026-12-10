package ntlm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestNegotiateMessage(t *testing.T) {
	t.Parallel()
	c := NewAnonymous("WS")
	msg, err := c.Start()
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	// MS-NLMP section 2.2.1.1, field by field. Flags per section 3.1.5.1.1:
	// REQUEST_TARGET 0x4, NTLM 0x200, ALWAYS_SIGN 0x8000, UNICODE 0x1 and
	// EXTENDED_SESSIONSECURITY 0x80000 make 0x00088205.
	want := []byte{
		'N', 'T', 'L', 'M', 'S', 'S', 'P', 0, // Signature
		0x01, 0x00, 0x00, 0x00, // MessageType NtLmNegotiate
		0x05, 0x82, 0x08, 0x00, // NegotiateFlags 0x00088205
		0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, // DomainNameFields: empty, offset 40
		0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, // WorkstationFields: empty, offset 40
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Version, zero without NEGOTIATE_VERSION
	}
	if !bytes.Equal(msg, want) {
		t.Errorf("Start() = % x\nwant      % x", msg, want)
	}
	flags := binary.LittleEndian.Uint32(msg[12:])
	for _, f := range []struct {
		name string
		bit  uint32
		set  bool
	}{
		{"UNICODE", NegotiateUnicode, true},
		{"OEM", NegotiateOEM, false},
		{"REQUEST_TARGET", RequestTarget, true},
		{"SIGN", NegotiateSign, false},
		{"SEAL", NegotiateSeal, false},
		{"LM_KEY", NegotiateLMKey, false},
		{"NTLM", NegotiateNTLM, true},
		{"ANONYMOUS", NegotiateAnonymous, false},
		{"OEM_DOMAIN_SUPPLIED", NegotiateOEMDomainSupplied, false},
		{"OEM_WORKSTATION_SUPPLIED", NegotiateOEMWorkstationSupplied, false},
		{"ALWAYS_SIGN", NegotiateAlwaysSign, true},
		{"EXTENDED_SESSIONSECURITY", NegotiateExtendedSessionSecurity, true},
		{"VERSION", NegotiateVersion, false},
		{"128", Negotiate128, false},
		{"KEY_EXCH", NegotiateKeyExch, false},
		{"56", Negotiate56, false},
	} {
		if got := flags&f.bit != 0; got != f.set {
			t.Errorf("NEGOTIATE flag %s set = %v, want %v", f.name, got, f.set)
		}
	}
	if _, err := c.Start(); err == nil {
		t.Error("second Start() succeeded")
	}
}

// authField reads a Len/MaxLen/BufferOffset triple of an
// AUTHENTICATE_MESSAGE and returns the bytes it points to.
func authField(t *testing.T, msg []byte, off int) (data []byte, offset uint32) {
	t.Helper()
	n := binary.LittleEndian.Uint16(msg[off:])
	maxLen := binary.LittleEndian.Uint16(msg[off+2:])
	offset = binary.LittleEndian.Uint32(msg[off+4:])
	if maxLen != n {
		t.Errorf("field at %d: MaxLen %d != Len %d", off, maxLen, n)
	}
	if int(offset)+int(n) > len(msg) {
		t.Fatalf("field at %d: offset %d length %d past the %d-byte message", off, offset, n, len(msg))
	}
	return msg[offset : int(offset)+int(n)], offset
}

func TestAnonymousAuthenticate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		workstation string
		challenge   []byte
		wantFlags   uint32
		wantWS      []byte
	}{
		{
			// The section 4.2.4.3 server offers everything; the
			// AUTHENTICATE flags keep what both sides set, plus ANONYMOUS.
			name:        "MS-NLMP 4.2.4.3 challenge",
			workstation: "COMPUTER",
			challenge:   challengeV2,
			wantFlags:   NegotiateUnicode | NegotiateNTLM | NegotiateAlwaysSign | NegotiateExtendedSessionSecurity | NegotiateAnonymous,
			wantWS:      utf16le("COMPUTER"),
		},
		{
			name:        "minimal server, no workstation",
			workstation: "",
			challenge:   challengeMsg(NegotiateUnicode|RequestTarget, utf16le("NAS"), nil),
			wantFlags:   NegotiateUnicode | RequestTarget | NegotiateAnonymous,
			wantWS:      []byte{},
		},
		{
			name:        "non-ASCII workstation",
			workstation: "Bühne",
			challenge:   challengeV1,
			wantFlags:   NegotiateUnicode | NegotiateNTLM | NegotiateAlwaysSign | NegotiateAnonymous,
			wantWS:      []byte{'B', 0, 0xfc, 0, 'h', 0, 'n', 0, 'e', 0},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := NewAnonymous(tt.workstation)
			if _, err := c.Start(); err != nil {
				t.Fatal(err)
			}
			msg, err := c.Continue(tt.challenge)
			if err != nil {
				t.Fatalf("Continue() error = %v", err)
			}
			if c.Challenge() == nil {
				t.Error("Challenge() = nil after Continue")
			}

			// MS-NLMP section 2.2.1.3 layout.
			if !bytes.Equal(msg[:8], []byte("NTLMSSP\x00")) {
				t.Errorf("Signature = % x", msg[:8])
			}
			if got := binary.LittleEndian.Uint32(msg[8:]); got != 3 {
				t.Errorf("MessageType = %d, want 3", got)
			}
			lm, _ := authField(t, msg, 12)
			nt, _ := authField(t, msg, 20)
			domain, domainOff := authField(t, msg, 28)
			user, userOff := authField(t, msg, 36)
			ws, wsOff := authField(t, msg, 44)
			key, _ := authField(t, msg, 52)
			if got := binary.LittleEndian.Uint32(msg[60:]); got != tt.wantFlags {
				t.Errorf("NegotiateFlags = %#08x, want %#08x", got, tt.wantFlags)
			}
			if !bytes.Equal(msg[64:72], make([]byte, 8)) {
				t.Errorf("Version = % x, want zero", msg[64:72])
			}
			if !bytes.Equal(msg[72:88], make([]byte, 16)) {
				t.Errorf("MIC = % x, want zero", msg[72:88])
			}

			// MS-NLMP section 3.2.5.1.2: the server takes the client as
			// ANONYMOUS when UserNameLen and the NT response are empty and
			// the LM response is Z(1) or empty. Sections 3.3.1 and 3.3.2
			// send Z(1).
			if len(user) != 0 || len(nt) != 0 {
				t.Errorf("UserName = % x, NtChallengeResponse = % x, want both empty", user, nt)
			}
			if !bytes.Equal(lm, []byte{0}) {
				t.Errorf("LmChallengeResponse = % x, want Z(1)", lm)
			}
			if len(domain) != 0 || len(key) != 0 {
				t.Errorf("DomainName = % x, EncryptedRandomSessionKey = % x, want both empty", domain, key)
			}
			if !bytes.Equal(ws, tt.wantWS) {
				t.Errorf("Workstation = % x, want % x", ws, tt.wantWS)
			}
			// Unicode strings start at even offsets (section 2.2.1.3).
			for _, off := range []uint32{domainOff, userOff, wsOff} {
				if off%2 != 0 || off < authenticateSize {
					t.Errorf("string offset %d is odd or inside the header", off)
				}
			}
			if want := authenticateSize + len(tt.wantWS) + 1; len(msg) != want {
				t.Errorf("message length = %d, want %d", len(msg), want)
			}

			if k := c.SessionKey(); k != nil {
				t.Errorf("SessionKey() = % x, want nil", k)
			}
			if mic, err := c.MIC([]byte("x")); mic != nil || err != nil {
				t.Errorf("MIC() = % x, %v, want nil, nil", mic, err)
			}
			if _, err := c.Continue(tt.challenge); err == nil {
				t.Error("second Continue() succeeded")
			}
		})
	}
}

func TestClientErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		start     bool
		challenge []byte
		want      error
	}{
		{name: "Continue before Start", start: false, challenge: challengeV2},
		{name: "malformed challenge", start: true, challenge: challengeV2[:20], want: ErrMalformed},
		{name: "OEM only", start: true, challenge: challengeMsg(NegotiateOEM|RequestTarget, []byte("NAS"), nil), want: ErrMalformed},
		{name: "workstation too long", start: true, challenge: challengeV2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ws := "WS"
			if tt.name == "workstation too long" {
				ws = string(bytes.Repeat([]byte{'x'}, 1<<15))
			}
			c := NewAnonymous(ws)
			if tt.start {
				if _, err := c.Start(); err != nil {
					t.Fatal(err)
				}
			}
			out, err := c.Continue(tt.challenge)
			if err == nil {
				t.Fatalf("Continue() = % x, want error", out)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("Continue() error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifyMICWithoutKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		mic     []byte
		wantErr bool
	}{
		{name: "nil", mic: nil},
		{name: "empty", mic: []byte{}},
		{name: "present", mic: make([]byte, 16), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := NewAnonymous("WS")
			err := c.VerifyMIC([]byte("data"), tt.mic)
			if (err != nil) != tt.wantErr {
				t.Fatalf("VerifyMIC() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr && !errors.Is(err, ErrNoKey) {
				t.Errorf("VerifyMIC() error = %v, want ErrNoKey", err)
			}
		})
	}
}

func TestOID(t *testing.T) {
	t.Parallel()
	if got := NewAnonymous("").OID().String(); got != "1.3.6.1.4.1.311.2.2.10" {
		t.Errorf("OID() = %s", got)
	}
}
