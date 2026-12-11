package ntlm_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/internal/spnego"
)

// Client must satisfy spnego.Mechanism without ntlm importing spnego.
var _ spnego.Mechanism = (*ntlm.Client)(nil)

// der encodes one DER element with a short-form length.
func der(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	return append([]byte{tag, byte(len(body))}, body...) //nolint:gosec // short-form lengths only
}

func TestAnonymousOverSPNEGO(t *testing.T) {
	t.Parallel()
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}

	// A minimal CHALLENGE_MESSAGE: Unicode, NTLM, ALWAYS_SIGN, no payload.
	challenge := []byte("NTLMSSP\x00")
	challenge = binary.LittleEndian.AppendUint32(challenge, 2)
	challenge = append(challenge, 0, 0, 0, 0, 48, 0, 0, 0)
	challenge = binary.LittleEndian.AppendUint32(challenge, ntlm.NegotiateUnicode|ntlm.NegotiateNTLM|ntlm.NegotiateAlwaysSign)
	challenge = append(challenge, 1, 2, 3, 4, 5, 6, 7, 8)
	challenge = append(challenge, make([]byte, 8)...)
	challenge = append(challenge, 0, 0, 0, 0, 48, 0, 0, 0)

	c := ntlm.NewAnonymous("WS")
	i := spnego.NewInitiator(c)
	init, err := i.InitToken()
	if err != nil {
		t.Fatalf("InitToken() error = %v", err)
	}
	if !bytes.Contains(init, []byte("NTLMSSP\x00\x01\x00\x00\x00")) {
		t.Errorf("InitToken() carries no NEGOTIATE_MESSAGE: % x", init)
	}

	// negTokenResp { accept-incomplete, NTLMSSP, CHALLENGE }
	reply := der(0xa1, der(0x30,
		der(0xa0, der(0x0a, []byte{1})),
		der(0xa1, ntlmOID),
		der(0xa2, der(0x04, challenge)),
	))
	out, done, err := i.Step(reply)
	if err != nil || done {
		t.Fatalf("Step(challenge) = %v, %v", done, err)
	}
	// The reply holds the AUTHENTICATE_MESSAGE and, without a key, no
	// mechListMIC: a1 L 30 L a2 L 04 L <message>.
	if len(out) < 8 || out[0] != 0xa1 || out[4] != 0xa2 {
		t.Fatalf("Step() output % x is not a NegTokenResp with only a responseToken", out)
	}
	if !bytes.Contains(out, []byte("NTLMSSP\x00\x03\x00\x00\x00")) {
		t.Errorf("Step() output carries no AUTHENTICATE_MESSAGE: % x", out)
	}
	if bytes.Contains(out, []byte{0xa3}) {
		t.Errorf("Step() output has a mechListMIC tag: % x", out)
	}

	out, done, err = i.Step(der(0xa1, der(0x30, der(0xa0, der(0x0a, []byte{0})))))
	if err != nil || !done || out != nil {
		t.Fatalf("Step(accept-completed) = % x, %v, %v", out, done, err)
	}
	if c.SessionKey() != nil {
		t.Error("anonymous session has a key")
	}
}
