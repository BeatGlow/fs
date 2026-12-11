package spnego

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"testing"
)

// DER building blocks for hand-written tokens. They are deliberately
// independent of the package's encoder.
var (
	// OBJECT IDENTIFIER 1.3.6.1.5.5.2: 1.3 is 0x2b, every other arc fits
	// one byte.
	oidSPNEGODER = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}

	// OBJECT IDENTIFIER 1.3.6.1.4.1.311.2.2.10: 311 is 0x82 0x37 in base 128.
	oidNTLMDER = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}

	// OBJECT IDENTIFIER 1.2.840.113554.1.2.2 (Kerberos).
	oidKerberosDER = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}
)

// tlv encodes one DER element with the given identifier octet.
func tlv(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	out := []byte{tag}
	switch n := len(body); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n)) //nolint:gosec // n < 0x10000
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n)) //nolint:gosec // test tokens stay below 16 MiB
	}
	return append(out, body...)
}

// respField builders for a server NegTokenResp.
func negState(v byte) []byte      { return tlv(0xa0, tlv(0x0a, []byte{v})) }
func supported(oid []byte) []byte { return tlv(0xa1, oid) }
func respToken(b string) []byte   { return tlv(0xa2, tlv(0x04, []byte(b))) }
func mechMIC(b string) []byte     { return tlv(0xa3, tlv(0x04, []byte(b))) }
func negResp(fields ...[]byte) []byte {
	return tlv(0xa1, tlv(0x30, fields...))
}

// stubMech is a scripted Mechanism. Continue maps each input to an output
// (a missing entry is an error, an entry of "" returns nil). The key, when
// set, becomes available after the Continue call that consumed keyAfter.
// MICs are "mic(" + data + ")" from the client and "srv(" + data + ")" from
// the server.
type stubMech struct {
	start    []byte
	steps    map[string]string
	keyAfter string
	key      []byte
	micErr   error

	haveKey bool
	inputs  []string
}

func (m *stubMech) OID() asn1.ObjectIdentifier { return oidNTLMSSP }

func (m *stubMech) Start() ([]byte, error) { return m.start, nil }

func (m *stubMech) Continue(in []byte) ([]byte, error) {
	m.inputs = append(m.inputs, string(in))
	out, ok := m.steps[string(in)]
	if !ok {
		return nil, errors.New("stub: unexpected token " + string(in))
	}
	if m.key != nil && string(in) == m.keyAfter {
		m.haveKey = true
	}
	if out == "" {
		return nil, nil
	}
	return []byte(out), nil
}

func (m *stubMech) SessionKey() []byte {
	if !m.haveKey {
		return nil
	}
	return m.key
}

func (m *stubMech) MIC(data []byte) ([]byte, error) {
	if m.micErr != nil {
		return nil, m.micErr
	}
	if !m.haveKey {
		return nil, nil
	}
	return []byte("mic(" + string(data) + ")"), nil
}

func (m *stubMech) VerifyMIC(data, mic []byte) error {
	if !m.haveKey {
		if len(mic) == 0 {
			return nil
		}
		return errors.New("stub: no key")
	}
	if string(mic) != "srv("+string(data)+")" {
		return errors.New("stub: bad MIC")
	}
	return nil
}

// mechTypesDER is the DER MechTypeList for the stub: SEQUENCE { NTLM OID }.
var mechTypesDER = tlv(0x30, oidNTLMDER)

func clientMIC() string { return "mic(" + string(mechTypesDER) + ")" }
func serverMIC() string { return "srv(" + string(mechTypesDER) + ")" }

func TestInitTokenGolden(t *testing.T) {
	t.Parallel()
	// RFC 2743 section 3.1 and RFC 4178 section 4.2.1, derived by hand:
	//   60 24                          [APPLICATION 0], 36 bytes
	//     06 06 2b 06 01 05 05 02      thisMech 1.3.6.1.5.5.2
	//     a0 1a                        negTokenInit [0], 26 bytes
	//       30 18                      NegTokenInit SEQUENCE, 24 bytes
	//         a0 0e                    mechTypes [0], 14 bytes
	//           30 0c                  MechTypeList, 12 bytes
	//             06 0a 2b 06 01 04 01 82 37 02 02 0a   NTLMSSP OID
	//         a2 06                    mechToken [2], 6 bytes
	//           04 04 de ad be ef      OCTET STRING
	want := []byte{
		0x60, 0x24,
		0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02,
		0xa0, 0x1a,
		0x30, 0x18,
		0xa0, 0x0e,
		0x30, 0x0c,
		0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
		0xa2, 0x06,
		0x04, 0x04, 0xde, 0xad, 0xbe, 0xef,
	}
	tests := []struct {
		name  string
		start []byte
		want  []byte
	}{
		{name: "with mechToken", start: []byte{0xde, 0xad, 0xbe, 0xef}, want: want},
		{
			name:  "without mechToken",
			start: nil,
			want:  tlv(0x60, oidSPNEGODER, tlv(0xa0, tlv(0x30, tlv(0xa0, mechTypesDER)))),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			i := NewInitiator(&stubMech{start: tt.start})
			got, err := i.InitToken()
			if err != nil {
				t.Fatalf("InitToken() error = %v", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("InitToken() = % x\nwant          % x", got, tt.want)
			}
			if _, err := i.InitToken(); err == nil {
				t.Error("second InitToken() succeeded")
			}
		})
	}
}

// exchange is one server token and the expected Step result.
type exchange struct {
	in      []byte
	want    []byte // expected client token, nil for none
	done    bool
	wantErr error // nil for success, unless anyErr
	anyErr  bool  // any error will do
}

func TestStep(t *testing.T) {
	t.Parallel()
	ntlmSteps := map[string]string{"challenge": "authenticate"}
	tests := []struct {
		name  string
		mech  *stubMech
		steps []exchange
	}{
		{
			name: "anonymous NTLM: incomplete then completed",
			mech: &stubMech{steps: ntlmSteps},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("challenge")),
					want: negResp(respToken("authenticate")),
				},
				{in: negResp(negState(0)), done: true},
			},
		},
		{
			name: "keyed NTLM: MICs exchanged",
			mech: &stubMech{steps: ntlmSteps, key: []byte("k"), keyAfter: "challenge"},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("challenge")),
					want: negResp(respToken("authenticate"), mechMIC(clientMIC())),
				},
				{in: negResp(negState(0), mechMIC(serverMIC())), done: true},
			},
		},
		{
			// RFC 4178 section 5 c) III; the macOS SMB server does this.
			name: "keyed NTLM: server omits its MIC",
			mech: &stubMech{steps: ntlmSteps, key: []byte("k"), keyAfter: "challenge"},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("challenge")),
					want: negResp(respToken("authenticate"), mechMIC(clientMIC())),
				},
				{in: negResp(negState(0)), done: true},
			},
		},
		{
			name: "keyed NTLM: bad server MIC",
			mech: &stubMech{steps: ntlmSteps, key: []byte("k"), keyAfter: "challenge"},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("challenge")),
					want: negResp(respToken("authenticate"), mechMIC(clientMIC())),
				},
				{in: negResp(negState(0), mechMIC("forged")), wantErr: ErrMechListMIC},
			},
		},
		{
			name: "MIC from a server for a keyless mechanism",
			mech: &stubMech{steps: ntlmSteps},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("challenge")), want: negResp(respToken("authenticate"))},
				{in: negResp(negState(0), mechMIC(serverMIC())), wantErr: ErrMechListMIC},
			},
		},
		{
			name: "empty MIC for a keyless mechanism",
			mech: &stubMech{steps: ntlmSteps},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("challenge")), want: negResp(respToken("authenticate"))},
				{in: negResp(negState(0), mechMIC("")), done: true},
			},
		},
		{
			name: "request-mic with keyed mechanism and no server MIC",
			mech: &stubMech{steps: ntlmSteps, key: []byte("k"), keyAfter: "challenge"},
			steps: []exchange{
				{
					in:   negResp(negState(3), supported(oidNTLMDER), respToken("challenge")),
					want: negResp(respToken("authenticate"), mechMIC(clientMIC())),
				},
				{in: negResp(negState(0)), wantErr: ErrMissingMIC, done: true},
			},
		},
		{
			name: "request-mic with keyless mechanism",
			mech: &stubMech{steps: ntlmSteps},
			steps: []exchange{
				{in: negResp(negState(3), supported(oidNTLMDER), respToken("challenge")), want: negResp(respToken("authenticate"))},
				{in: negResp(negState(0)), done: true},
			},
		},
		{
			name: "acceptor sends the last token and a MIC",
			mech: &stubMech{steps: map[string]string{"reply": ""}, key: []byte("k"), keyAfter: "reply"},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("reply"), mechMIC(serverMIC())),
					want: negResp(negState(0), mechMIC(clientMIC())),
				},
				{in: negResp(negState(0)), done: true},
			},
		},
		{
			name: "acceptor sends the last token and MIC, nothing more after ours",
			mech: &stubMech{steps: map[string]string{"reply": ""}, key: []byte("k"), keyAfter: "reply"},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("reply"), mechMIC(serverMIC())),
					want: negResp(negState(0), mechMIC(clientMIC())),
				},
				{in: negResp(negState(1), mechMIC(serverMIC())), wantErr: errProtocol},
			},
		},
		{
			name: "server MIC in its own token",
			mech: &stubMech{steps: ntlmSteps, key: []byte("k"), keyAfter: "challenge"},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("challenge")),
					want: negResp(respToken("authenticate"), mechMIC(clientMIC())),
				},
				{in: negResp(negState(1), mechMIC(serverMIC()))},
				{in: negResp(negState(0)), done: true},
			},
		},
		{
			name: "completed in the first reply",
			mech: &stubMech{steps: map[string]string{"ap-rep": ""}},
			steps: []exchange{
				{in: negResp(negState(0), supported(oidNTLMDER), respToken("ap-rep")), done: true},
			},
		},
		{
			name: "completed without supportedMech",
			mech: &stubMech{},
			steps: []exchange{
				{in: negResp(negState(0)), done: true},
			},
		},
		{
			name: "absent negState inferred from the mechanism",
			mech: &stubMech{steps: map[string]string{"challenge": "authenticate", "final": ""}},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("challenge")), want: negResp(respToken("authenticate"))},
				{in: negResp(respToken("final")), done: true},
			},
		},
		{
			name: "later supportedMech ignored",
			mech: &stubMech{steps: ntlmSteps},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("challenge")), want: negResp(respToken("authenticate"))},
				{in: negResp(negState(0), supported(oidKerberosDER)), done: true},
			},
		},
		{
			name: "unknown extension field",
			mech: &stubMech{},
			steps: []exchange{
				{in: negResp(negState(0), tlv(0xa5, tlv(0x05)), tlv(0xa7)), done: true},
			},
		},
		{
			name:  "reject in the first reply",
			mech:  &stubMech{},
			steps: []exchange{{in: negResp(negState(2)), wantErr: errRejected}},
		},
		{
			name: "reject later",
			mech: &stubMech{steps: ntlmSteps},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("challenge")), want: negResp(respToken("authenticate"))},
				{in: negResp(negState(2)), wantErr: errRejected},
			},
		},
		{
			name:  "wrong supportedMech",
			mech:  &stubMech{steps: ntlmSteps},
			steps: []exchange{{in: negResp(negState(1), supported(oidKerberosDER), respToken("challenge")), wantErr: errProtocol}},
		},
		{
			name:  "first reply without negState",
			mech:  &stubMech{steps: ntlmSteps},
			steps: []exchange{{in: negResp(supported(oidNTLMDER), respToken("challenge")), wantErr: errProtocol}},
		},
		{
			name:  "incomplete without responseToken",
			mech:  &stubMech{},
			steps: []exchange{{in: negResp(negState(1), supported(oidNTLMDER)), wantErr: errProtocol}},
		},
		{
			name: "later reply without state or token",
			mech: &stubMech{steps: ntlmSteps},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("challenge")), want: negResp(respToken("authenticate"))},
				{in: negResp(), wantErr: errProtocol},
			},
		},
		{
			name: "request-mic after the first reply",
			mech: &stubMech{steps: ntlmSteps},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("challenge")), want: negResp(respToken("authenticate"))},
				{in: negResp(negState(3), respToken("x")), wantErr: errProtocol},
			},
		},
		{
			name: "incomplete but nothing to send",
			mech: &stubMech{steps: map[string]string{"a": ""}},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("a")), wantErr: errProtocol},
			},
		},
		{
			name: "responseToken after the mechanism finished",
			mech: &stubMech{steps: map[string]string{"reply": ""}, key: []byte("k"), keyAfter: "reply"},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("reply"), mechMIC(serverMIC())),
					want: negResp(negState(0), mechMIC(clientMIC())),
				},
				{in: negResp(negState(1), respToken("x")), wantErr: errProtocol},
			},
		},
		{
			name:  "completed while the mechanism has more to send",
			mech:  &stubMech{steps: ntlmSteps},
			steps: []exchange{{in: negResp(negState(0), supported(oidNTLMDER), respToken("challenge")), wantErr: errProtocol}},
		},
		{
			name:  "mechanism error",
			mech:  &stubMech{steps: ntlmSteps},
			steps: []exchange{{in: negResp(negState(1), supported(oidNTLMDER), respToken("garbage")), anyErr: true}},
		},
		{
			name: "MIC computation error",
			mech: &stubMech{steps: ntlmSteps, key: []byte("k"), keyAfter: "challenge", micErr: errors.New("boom")},
			steps: []exchange{
				{in: negResp(negState(1), supported(oidNTLMDER), respToken("challenge")), anyErr: true},
			},
		},
		{
			name: "second server MIC",
			mech: &stubMech{steps: ntlmSteps, key: []byte("k"), keyAfter: "challenge"},
			steps: []exchange{
				{
					in:   negResp(negState(1), supported(oidNTLMDER), respToken("challenge")),
					want: negResp(respToken("authenticate"), mechMIC(clientMIC())),
				},
				{in: negResp(negState(1), mechMIC(serverMIC()))},
				{in: negResp(negState(0), mechMIC(serverMIC())), wantErr: errProtocol},
			},
		},
		{
			name:  "malformed token",
			mech:  &stubMech{},
			steps: []exchange{{in: []byte{0xa1, 0x05, 0x30}, wantErr: errMalformed}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			i := NewInitiator(tt.mech)
			if _, err := i.InitToken(); err != nil {
				t.Fatalf("InitToken() error = %v", err)
			}
			for n, ex := range tt.steps {
				out, done, err := i.Step(ex.in)
				switch {
				case ex.anyErr && err == nil:
					t.Fatalf("step %d: Step() succeeded, want an error", n)
				case ex.anyErr:
				case ex.wantErr != nil && !errors.Is(err, ex.wantErr):
					t.Fatalf("step %d: Step() error = %v, want %v", n, err, ex.wantErr)
				case ex.wantErr == nil && !ex.anyErr && err != nil:
					t.Fatalf("step %d: Step() error = %v", n, err)
				}
				if !bytes.Equal(out, ex.want) {
					t.Errorf("step %d: Step() out = % x\nwant                % x", n, out, ex.want)
				}
				if done != ex.done {
					t.Errorf("step %d: Step() done = %v, want %v", n, done, ex.done)
				}
				if err != nil {
					if _, _, err := i.Step(ex.in); err == nil {
						t.Errorf("Step() after a failure succeeded")
					}
					return
				}
			}
			if _, _, err := i.Step(negResp(negState(0))); err == nil {
				t.Errorf("Step() after the last exchange succeeded")
			}
		})
	}
}

func TestStepOutputBytes(t *testing.T) {
	t.Parallel()
	// The client NegTokenResp carrying "auth", derived by hand from RFC 4178
	// section 4.2.2:
	//   a1 0a            negTokenResp [1], 10 bytes
	//     30 08          SEQUENCE, 8 bytes
	//       a2 06        responseToken [2], 6 bytes
	//         04 04 61 75 74 68
	want := []byte{0xa1, 0x0a, 0x30, 0x08, 0xa2, 0x06, 0x04, 0x04, 'a', 'u', 't', 'h'}
	i := NewInitiator(&stubMech{steps: map[string]string{"c": "auth"}})
	if _, err := i.InitToken(); err != nil {
		t.Fatal(err)
	}
	out, done, err := i.Step(negResp(negState(1), supported(oidNTLMDER), respToken("c")))
	if err != nil || done {
		t.Fatalf("Step() = %v, %v", done, err)
	}
	if !bytes.Equal(out, want) {
		t.Errorf("Step() = % x, want % x", out, want)
	}
}

func TestStepBeforeInitToken(t *testing.T) {
	t.Parallel()
	i := NewInitiator(&stubMech{})
	if _, _, err := i.Step(negResp(negState(0))); err == nil {
		t.Error("Step() before InitToken() succeeded")
	}
}

func TestParseNegTokenRespErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		token []byte
	}{
		{name: "empty", token: nil},
		{name: "negTokenInit choice", token: tlv(0xa0, tlv(0x30))},
		{name: "trailing byte", token: append(negResp(negState(0)), 0)},
		{name: "not a sequence", token: tlv(0xa1, tlv(0x31))},
		{name: "data after sequence", token: tlv(0xa1, tlv(0x30), tlv(0x05))},
		{name: "negState not enumerated", token: negResp(tlv(0xa0, tlv(0x02, []byte{0})))},
		{name: "negState trailing", token: negResp(tlv(0xa0, tlv(0x0a, []byte{0}), tlv(0x05)))},
		{name: "negState out of range", token: negResp(negState(4))},
		{name: "negState negative", token: negResp(tlv(0xa0, tlv(0x0a, []byte{0xff})))},
		{name: "supportedMech not an OID", token: negResp(tlv(0xa1, tlv(0x04)))},
		{name: "supportedMech trailing", token: negResp(tlv(0xa1, oidNTLMDER, tlv(0x05)))},
		{name: "responseToken not octets", token: negResp(tlv(0xa2, tlv(0x02, []byte{1})))},
		{name: "responseToken trailing", token: negResp(tlv(0xa2, tlv(0x04), tlv(0x05)))},
		{name: "mechListMIC not octets", token: negResp(tlv(0xa3, tlv(0x02, []byte{1})))},
		{name: "mechListMIC trailing", token: negResp(tlv(0xa3, tlv(0x04), tlv(0x05)))},
		{name: "fields out of order", token: negResp(respToken("x"), negState(0))},
		{name: "duplicate field", token: negResp(negState(0), negState(0))},
		{name: "universal extra field", token: negResp(negState(0), tlv(0x04))},
		{name: "unordered extensions", token: negResp(negState(0), tlv(0xa6), tlv(0xa5))},
		{name: "high tag number", token: negResp(negState(0), []byte{0xbf, 0x1f, 0x00})},
		{name: "truncated extension", token: negResp(negState(0), []byte{0xa5, 0x05})},
		{name: "oversized", token: negResp(respToken(string(make([]byte, maxTokenSize))))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseNegTokenResp(tt.token); !errors.Is(err, errMalformed) {
				t.Errorf("parseNegTokenResp() error = %v, want ErrMalformed", err)
			}
		})
	}
}

func FuzzNegTokenResp(f *testing.F) {
	f.Add(negResp(negState(1), supported(oidNTLMDER), respToken("challenge")))
	f.Add(negResp(negState(0), mechMIC(serverMIC())))
	f.Add(negResp(negState(3), supported(oidNTLMDER), respToken("reply"), mechMIC(serverMIC()), tlv(0xa4)))
	f.Add([]byte{0xa1, 0x80})
	f.Fuzz(func(t *testing.T, token []byte) {
		mech := &stubMech{
			steps:    map[string]string{"challenge": "authenticate", "reply": ""},
			key:      []byte("k"),
			keyAfter: "challenge",
		}
		i := NewInitiator(mech)
		if _, err := i.InitToken(); err != nil {
			t.Fatal(err)
		}
		out, done, err := i.Step(token)
		if err != nil && (out != nil || done) {
			t.Fatalf("Step() = % x, %v with error %v", out, done, err)
		}
		if out != nil {
			if _, err := parseNegTokenResp(out); err != nil {
				t.Fatalf("Step() produced an undecodable token: %v", err)
			}
		}
	})
}

func TestFinish(t *testing.T) {
	t.Parallel()
	ntlmSteps := map[string]string{"challenge": "authenticate"}
	keyed := func() *stubMech { return &stubMech{steps: ntlmSteps, key: []byte("k"), keyAfter: "challenge"} }
	tests := []struct {
		name    string
		mech    *stubMech
		init    bool     // call InitToken first
		replies [][]byte // server tokens passed to Step before Finish
		wantErr error    // nil for success; errAny for any error
	}{
		{name: "before InitToken", mech: keyed(), wantErr: errAny},
		{
			// The server asked for a MIC and then ended the exchange with
			// no token at all, so the MIC never came.
			name:    "request-mic, keyed, no server MIC",
			mech:    keyed(),
			init:    true,
			replies: [][]byte{negResp(negState(3), supported(oidNTLMDER), respToken("challenge"))},
			wantErr: ErrMissingMIC,
		},
		{
			name:    "request-mic, keyless",
			mech:    &stubMech{steps: ntlmSteps},
			init:    true,
			replies: [][]byte{negResp(negState(3), supported(oidNTLMDER), respToken("challenge"))},
		},
		{
			// RFC 4178 section 5 c) III: without request-mic the server
			// may complete without a MIC.
			name:    "accept-incomplete, keyed, no server MIC",
			mech:    keyed(),
			init:    true,
			replies: [][]byte{negResp(negState(1), supported(oidNTLMDER), respToken("challenge"))},
		},
		{
			name:    "after a completed Step",
			mech:    keyed(),
			init:    true,
			replies: [][]byte{negResp(negState(3), supported(oidNTLMDER), respToken("challenge")), negResp(negState(0), mechMIC(serverMIC()))},
		},
		{
			name:    "after a failed Step",
			mech:    keyed(),
			init:    true,
			replies: [][]byte{negResp(negState(2))},
			wantErr: errAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			i := NewInitiator(tt.mech)
			if tt.init {
				if _, err := i.InitToken(); err != nil {
					t.Fatal(err)
				}
			}
			for _, r := range tt.replies {
				_, _, _ = i.Step(r)
			}
			err := i.Finish()
			switch {
			case tt.wantErr == nil && err != nil:
				t.Fatalf("Finish() = %v, want nil", err)
			case errors.Is(tt.wantErr, errAny) && err == nil, tt.wantErr != nil && !errors.Is(tt.wantErr, errAny) && !errors.Is(err, tt.wantErr):
				t.Fatalf("Finish() = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr != nil {
				if err := i.Finish(); err == nil {
					t.Error("second Finish() after a failure succeeded")
				}
				return
			}
			if err := i.Finish(); err != nil {
				t.Errorf("second Finish() = %v", err)
			}
			if _, _, err := i.Step(negResp(negState(0))); err == nil {
				t.Error("Step() after Finish succeeded")
			}
		})
	}
}

// errAny stands for "some error" in a test table.
var errAny = errors.New("any error")
