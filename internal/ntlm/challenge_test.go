package ntlm

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// challengeV2 is the CHALLENGE_MESSAGE of MS-NLMP section 4.2.4.3 (NTLMv2
// example): flags 0xe28a8233, TargetName "Server", TargetInfo with
// MsvAvNbDomainName "Domain" and MsvAvNbComputerName "Server".
var challengeV2 = mustHex(
	"4e544c4d53535000020000000c000c00" +
		"3800000033828ae20123456789abcdef" +
		"00000000000000002400240044000000" +
		"060070170000000f5300650072007600" +
		"6500720002000c0044006f006d006100" +
		"69006e0001000c005300650072007600" +
		"6500720000000000")

// challengeV1 is the CHALLENGE_MESSAGE of MS-NLMP section 4.2.2.3 (NTLMv1
// example): flags 0xe2028233, no TargetInfo.
var challengeV1 = mustHex(
	"4e544c4d53535000020000000c000c00" +
		"38000000338202e20123456789abcdef" +
		"00000000000000000000000000000000" +
		"060070170000000f5300650072007600" +
		"65007200")

// utf16le encodes ASCII s as UTF-16LE for hand-built messages.
func utf16le(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r), 0) //nolint:gosec // ASCII test strings
	}
	return b
}

// encodeAVPair encodes one AV_PAIR.
func encodeAVPair(id uint16, value []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, id)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(value))) //nolint:gosec // test data is small
	return append(b, value...)
}

var eolPair = []byte{0, 0, 0, 0}

// challengeMsg hand-builds a CHALLENGE_MESSAGE with a 56-byte header
// (Version included) and the TargetName followed by the TargetInfo in the
// payload.
func challengeMsg(flags uint32, target, info []byte) []byte {
	const header = 56
	b := []byte("NTLMSSP\x00")
	b = binary.LittleEndian.AppendUint32(b, 2)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(target))) //nolint:gosec // test data is small
	b = binary.LittleEndian.AppendUint16(b, uint16(len(target))) //nolint:gosec // test data is small
	b = binary.LittleEndian.AppendUint32(b, header)
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = append(b, 1, 2, 3, 4, 5, 6, 7, 8)                               // ServerChallenge
	b = append(b, make([]byte, 8)...)                                   // Reserved
	b = binary.LittleEndian.AppendUint16(b, uint16(len(info)))          //nolint:gosec // test data is small
	b = binary.LittleEndian.AppendUint16(b, uint16(len(info)))          //nolint:gosec // test data is small
	b = binary.LittleEndian.AppendUint32(b, header+uint32(len(target))) //nolint:gosec // test data is small
	b = append(b, 6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f)                      // Version
	b = append(b, target...)
	return append(b, info...)
}

func TestParseChallenge(t *testing.T) {
	t.Parallel()
	const uniTarget = NegotiateUnicode | requestTarget | negotiateTargetInfo
	tests := []struct {
		name string
		msg  []byte
		want *challengeMessage
	}{
		{
			name: "MS-NLMP 4.2.4.3",
			msg:  challengeV2,
			want: &challengeMessage{
				Flags:           0xe28a8233,
				serverChallenge: [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
				targetName:      "Server",
				targetInfo: []avPair{
					{ID: avNbDomainName, Value: utf16le("Domain")},
					{ID: avNbComputerName, Value: utf16le("Server")},
				},
				Version: [8]byte{0x06, 0x00, 0x70, 0x17, 0x00, 0x00, 0x00, 0x0f},
			},
		},
		{
			name: "MS-NLMP 4.2.2.3",
			msg:  challengeV1,
			want: &challengeMessage{
				Flags:           0xe2028233,
				serverChallenge: [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
				targetName:      "Server",
				Version:         [8]byte{0x06, 0x00, 0x70, 0x17, 0x00, 0x00, 0x00, 0x0f},
			},
		},
		{
			name: "OEM target name",
			msg:  challengeMsg(negotiateOEM|requestTarget, []byte("SRV\xe9"), nil),
			want: &challengeMessage{Flags: negotiateOEM | requestTarget, serverChallenge: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, targetName: "SRV�"},
		},
		{
			name: "Unicode wins over OEM",
			msg:  challengeMsg(NegotiateUnicode|negotiateOEM|requestTarget, utf16le("NAS"), nil),
			want: &challengeMessage{Flags: NegotiateUnicode | negotiateOEM | requestTarget, serverChallenge: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, targetName: "NAS"},
		},
		{
			name: "fields decoded without their flags",
			msg:  challengeMsg(NegotiateUnicode, utf16le("NAS"), append(encodeAVPair(avNbComputerName, utf16le("NAS")), eolPair...)),
			want: &challengeMessage{
				Flags:           NegotiateUnicode,
				serverChallenge: [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
				targetName:      "NAS",
				targetInfo:      []avPair{{ID: avNbComputerName, Value: utf16le("NAS")}},
			},
		},
		{
			name: "empty TargetInfo",
			msg:  challengeMsg(uniTarget, nil, nil),
			want: &challengeMessage{Flags: uniTarget, serverChallenge: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}},
		},
		{
			name: "only MsvAvEOL",
			msg:  challengeMsg(uniTarget, nil, eolPair),
			want: &challengeMessage{Flags: uniTarget, serverChallenge: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}},
		},
		{
			name: "timestamp, flags and unknown pairs",
			msg: challengeMsg(uniTarget, utf16le("WORKGROUP"), bytes.Join([][]byte{
				encodeAVPair(avNbComputerName, utf16le("NAS")),
				encodeAVPair(avTimestamp, []byte{1, 2, 3, 4, 5, 6, 7, 8}),
				encodeAVPair(avFlags, []byte{2, 0, 0, 0}),
				encodeAVPair(0x7777, []byte{9}),
				encodeAVPair(avSingleHost, nil),
				eolPair,
			}, nil)),
			want: &challengeMessage{
				Flags:           uniTarget,
				serverChallenge: [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
				targetName:      "WORKGROUP",
				targetInfo: []avPair{
					{ID: avNbComputerName, Value: utf16le("NAS")},
					{ID: avTimestamp, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
					{ID: avFlags, Value: []byte{2, 0, 0, 0}},
					{ID: 0x7777, Value: []byte{9}},
					{ID: avSingleHost, Value: []byte{}},
				},
			},
		},
		{
			name: "non-BMP target name",
			msg:  challengeMsg(NegotiateUnicode|requestTarget, []byte{0x3d, 0xd8, 0xb5, 0xdc}, nil),
			want: &challengeMessage{Flags: NegotiateUnicode | requestTarget, serverChallenge: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, targetName: "\U0001F4B5"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseChallenge(tt.msg)
			if err != nil {
				t.Fatalf("ParseChallenge() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseChallenge() = %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseChallengeCopies(t *testing.T) {
	t.Parallel()
	msg := bytes.Clone(challengeV2)
	c, err := parseChallenge(msg)
	if err != nil {
		t.Fatal(err)
	}
	clear(msg)
	if got, _ := c.lookupString(avNbComputerName); got != "Server" {
		t.Errorf("AV pair aliases the input: %q", got)
	}
}

func TestChallengeLookup(t *testing.T) {
	t.Parallel()
	c, err := parseChallenge(challengeV2)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		id     uint16
		want   string
		wantOK bool
	}{
		{id: avNbComputerName, want: "Server", wantOK: true},
		{id: avNbDomainName, want: "Domain", wantOK: true},
		{id: avDNSComputerName, want: "", wantOK: false},
	}
	for _, tt := range tests {
		got, ok := c.lookupString(tt.id)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("LookupString(%#x) = %q, %v, want %q, %v", tt.id, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestParseChallengeErrors(t *testing.T) {
	t.Parallel()
	const uniTarget = NegotiateUnicode | requestTarget | negotiateTargetInfo
	withByte := func(msg []byte, off int, v byte) []byte {
		msg = bytes.Clone(msg)
		msg[off] = v
		return msg
	}
	var tooMany [][]byte
	for range maxAVPairs {
		tooMany = append(tooMany, encodeAVPair(avNbComputerName, nil))
	}
	tooMany = append(tooMany, eolPair)
	// Without NegotiateVersion and with empty fields, the fixed header alone
	// is a whole message.
	shortNoVersion := challengeMsg(NegotiateUnicode, nil, nil)[:challengeHeaderSize]

	tests := []struct {
		name string
		msg  []byte
	}{
		{name: "empty", msg: nil},
		{name: "truncated header", msg: challengeV2[:47]},
		{name: "truncated before Version", msg: challengeV2[:50]},
		{name: "truncated payload", msg: challengeV2[:len(challengeV2)-1]},
		{name: "bad signature", msg: withByte(challengeV2, 0, 'n')},
		{name: "signature without NUL", msg: withByte(challengeV2, 7, ' ')},
		{name: "NEGOTIATE type", msg: withByte(challengeV2, 8, 1)},
		{name: "AUTHENTICATE type", msg: withByte(challengeV2, 8, 3)},
		{name: "high type bits", msg: withByte(challengeV2, 11, 1)},
		{name: "neither Unicode nor OEM", msg: withByte(challengeV2, 20, 0x30)},
		{name: "TargetName past end", msg: withByte(challengeV2, 16, 0x60)},
		{name: "TargetName offset overflow", msg: withByte(challengeV2, 19, 0xff)},
		{name: "TargetName inside header", msg: withByte(challengeV2, 16, 0x10)},
		{name: "TargetName odd length", msg: withByte(challengeV2, 12, 0x0b)},
		{name: "TargetInfo past end", msg: withByte(challengeV2, 44, 0x50)},
		{name: "TargetInfo too long", msg: withByte(challengeV2, 40, 0x30)},
		{name: "AV list without EOL", msg: challengeMsg(uniTarget, nil, encodeAVPair(avNbComputerName, utf16le("NAS")))},
		{name: "AV list empty pair header", msg: challengeMsg(uniTarget, nil, []byte{0, 0})},
		{name: "AV pair overruns", msg: challengeMsg(uniTarget, nil, append(encodeAVPair(avNbComputerName, utf16le("NAS"))[:4], 'N', 0))},
		{name: "EOL with length", msg: challengeMsg(uniTarget, nil, encodeAVPair(avEOL, []byte{0}))},
		{name: "data after EOL", msg: challengeMsg(uniTarget, nil, append(bytes.Clone(eolPair), 0))},
		{name: "too many AV pairs", msg: challengeMsg(uniTarget, nil, bytes.Join(tooMany, nil))},
		{name: "short MsvAvFlags", msg: challengeMsg(uniTarget, nil, append(encodeAVPair(avFlags, []byte{2, 0}), eolPair...))},
		{name: "long MsvAvTimestamp", msg: challengeMsg(uniTarget, nil, append(encodeAVPair(avTimestamp, make([]byte, 9)), eolPair...))},
		{name: "odd NetBIOS name", msg: challengeMsg(uniTarget, nil, append(encodeAVPair(avNbDomainName, []byte("abc")), eolPair...))},
		{name: "oversized", msg: append(bytes.Clone(challengeV2), make([]byte, maxMessageSize)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseChallenge(tt.msg)
			if !errors.Is(err, errMalformed) {
				t.Fatalf("ParseChallenge() = %+v, %v, want ErrMalformed", got, err)
			}
		})
	}

	if _, err := parseChallenge(shortNoVersion); err != nil {
		t.Errorf("ParseChallenge(48-byte header) error = %v", err)
	}
}

func TestDecodeOEM(t *testing.T) {
	t.Parallel()
	if got := decodeOEM([]byte("ab\x80c")); got != "ab�c" {
		t.Errorf("decodeOEM() = %q", got)
	}
	if got := decodeUTF16([]byte{0x00, 0xd8, 'a', 0}); !strings.HasPrefix(got, "�") {
		t.Errorf("decodeUTF16(unpaired surrogate) = %q", got)
	}
}

func FuzzChallenge(f *testing.F) {
	f.Add(challengeV2)
	f.Add(challengeV1)
	f.Add(challengeMsg(NegotiateUnicode|requestTarget|negotiateTargetInfo, utf16le("NAS"), append(encodeAVPair(avTimestamp, make([]byte, 8)), eolPair...)))
	f.Fuzz(func(t *testing.T, msg []byte) {
		c, err := parseChallenge(msg)
		if err != nil {
			if c != nil {
				t.Fatalf("ParseChallenge() returned a Challenge with error %v", err)
			}
			return
		}
		if len(c.targetInfo) >= maxAVPairs {
			t.Fatalf("ParseChallenge() returned %d AV pairs", len(c.targetInfo))
		}
		for _, p := range c.targetInfo {
			if p.ID == avEOL {
				t.Fatal("ParseChallenge() kept MsvAvEOL in TargetInfo")
			}
		}
		// A valid challenge must drive a Client to an AUTHENTICATE_MESSAGE
		// or a clean error.
		cl := NewAnonymous("WS")
		if _, err := cl.Start(); err != nil {
			t.Fatal(err)
		}
		auth, err := cl.Continue(msg)
		if err == nil && len(auth) < authenticateSize {
			t.Fatalf("Continue() returned %d bytes", len(auth))
		}
	})
}
