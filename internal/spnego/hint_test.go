package spnego

import (
	"bytes"
	encasn1 "encoding/asn1"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
)

// msSPNGExample is the annotated NegTokenInit2 of MS-SPNG section 4: mechTypes
// NEGOEX and NTLM, a NEGOEX mechToken and negHints with hintName
// "not_defined_in_RFC4178@please_ignore".
var msSPNGExample = mustHex(
	"6082015d06062b0601050502a0820151" +
		"3082014da01a3018060a2b0601040182" +
		"3702021e060a2b06010401823702020a" +
		"a28201010481fe4e45474f4558545301" +
		"000000000000006000000070000000cf" +
		"fa11765e12599a347d766852bfce7097" +
		"458710bb8242b4c7dfbad2da897aa311" +
		"a7d868463430952562dc13c554f20100" +
		"00000000000000600000000100000000" +
		"000000000000005c33530deaf90d4db2" +
		"ec4ae3786ec3084e45474f4558545303" +
		"00000001000000400000008e000000cf" +
		"fa11765e12599a347d766852bfce705c" +
		"33530deaf90d4db2ec4ae3786ec30840" +
		"0000004e000000304ca04a3048302a80" +
		"283026312430220603550403131b584d" +
		"4c50726f766964657220496e7465726d" +
		"656469617465204341301a8018301631" +
		"1430120603550403130b584d4c50726f" +
		"7669646572a32a3028a0261b246e6f74" +
		"5f646566696e65645f696e5f52464334" +
		"31373840706c656173655f69676e6f72" +
		"65")

var oidNEGOEX = encasn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 30}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// gssWrap frames inner as an InitialContextToken for SPNEGO (RFC 2743
// section 3.1).
func gssWrap(inner ...[]byte) []byte {
	return tlv(0x60, append([][]byte{oidSPNEGODER}, inner...)...)
}

func TestHintMechs(t *testing.T) {
	t.Parallel()
	hintName := tlv(0xa3, tlv(0x30, tlv(0xa0, tlv(0x1b, []byte("not_defined_in_RFC4178@please_ignore")))))
	tests := []struct {
		name  string
		token []byte
		want  []encasn1.ObjectIdentifier
	}{
		{name: "empty", token: nil, want: nil},
		{name: "MS-SPNG section 4 example", token: msSPNGExample, want: []encasn1.ObjectIdentifier{oidNEGOEX, oidNTLMSSP}},
		{
			name:  "NTLM only with negHints",
			token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(0x30, oidNTLMDER)), hintName))),
			want:  []encasn1.ObjectIdentifier{oidNTLMSSP},
		},
		{
			name:  "no mechTypes",
			token: gssWrap(tlv(0xa0, tlv(0x30, hintName))),
			want:  nil,
		},
		{
			name:  "all fields and an extension",
			token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(0x30, oidNTLMDER)), tlv(0xa1, tlv(0x03, []byte{0x00})), tlv(0xa2, tlv(0x04, []byte{1})), hintName, tlv(0xa4, tlv(0x04, []byte{2})), tlv(0xa9, nil)))),
			want:  []encasn1.ObjectIdentifier{oidNTLMSSP},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := hintMechs(tt.token)
			if err != nil {
				t.Fatalf("HintMechs() error = %v", err)
			}
			if !slices.EqualFunc(got, tt.want, encasn1.ObjectIdentifier.Equal) {
				t.Errorf("HintMechs() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHintMechsErrors(t *testing.T) {
	t.Parallel()
	mechTypes := tlv(0xa0, tlv(0x30, oidNTLMDER))
	var many [][]byte
	for range maxMechTypes + 1 {
		many = append(many, oidNTLMDER)
	}
	tests := []struct {
		name  string
		token []byte
	}{
		{name: "truncated example", token: msSPNGExample[:len(msSPNGExample)-1]},
		{name: "trailing byte", token: append(slices.Clone(msSPNGExample), 0)},
		{name: "not application 0", token: tlv(0x30, oidSPNEGODER)},
		{name: "no OID", token: tlv(0x60)},
		{name: "wrong mechanism OID", token: tlv(0x60, oidNTLMDER, tlv(0xa0, tlv(0x30, mechTypes)))},
		{name: "negTokenResp instead of init", token: gssWrap(tlv(0xa1, tlv(0x30)))},
		{name: "data after choice", token: gssWrap(tlv(0xa0, tlv(0x30)), []byte{0x05, 0x00})},
		{name: "choice not a sequence", token: gssWrap(tlv(0xa0, tlv(0x31)))},
		{name: "data after sequence", token: gssWrap(tlv(0xa0, tlv(0x30), tlv(0x05)))},
		{name: "mechTypes not a sequence", token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa0, oidNTLMDER))))},
		{name: "mechTypes trailing", token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(0x30, oidNTLMDER), tlv(0x05)))))},
		{name: "bad OID in list", token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(0x30, tlv(0x06))))))},
		{name: "integer in list", token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(0x30, tlv(0x02, []byte{1}))))))},
		{name: "too many mechTypes", token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(0x30, many...)))))},
		{name: "fields out of order", token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa3, nil), mechTypes)))},
		{name: "universal field", token: gssWrap(tlv(0xa0, tlv(0x30, mechTypes, tlv(0x04))))},
		{name: "indefinite length", token: []byte{0x60, 0x80, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0x00, 0x00}},
		{name: "oversized", token: gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa2, tlv(0x04, make([]byte, maxTokenSize))))))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := hintMechs(tt.token)
			if !errors.Is(err, errMalformed) {
				t.Fatalf("HintMechs() = %v, %v, want ErrMalformed", got, err)
			}
		})
	}
}

func FuzzHintMechs(f *testing.F) {
	f.Add(msSPNGExample)
	f.Add(gssWrap(tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(0x30, oidNTLMDER))))))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, token []byte) {
		oids, err := hintMechs(token)
		if err != nil && oids != nil {
			t.Fatalf("HintMechs() returned OIDs with error %v", err)
		}
		if len(oids) > maxMechTypes {
			t.Fatalf("HintMechs() returned %d OIDs", len(oids))
		}
		if err == nil && len(token) > 0 && !bytes.HasPrefix(token, []byte{0x60}) {
			t.Fatalf("HintMechs() accepted a token without GSS framing")
		}
	})
}
