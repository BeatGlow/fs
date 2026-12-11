package smbtest

import (
	"bytes"
	"testing"
)

// validateBody builds an IOCTL request body carrying a
// VALIDATE_NEGOTIATE_INFO request ([MS-SMB2] 2.2.31.4).
func validateBody(caps uint32, guid string, secMode uint16, dialects []uint16, maxOut uint32) []byte {
	in := le16.AppendUint32(nil, caps)
	in = append(in, guid...)
	in = le16.AppendUint16(in, secMode)
	in = le16.AppendUint16(in, u16(len(dialects)))
	for _, d := range dialects {
		in = le16.AppendUint16(in, d)
	}
	b := ioctlBody(0x00140204, allFF, maxOut, 1)
	le16.PutUint32(b[28:], u32(len(in)))
	return append(b, in...)
}

func TestValidateNegotiate(t *testing.T) {
	t.Parallel()
	const guid = "client-guid-0123" // what negReq.build sends
	tests := []struct {
		name     string
		dialect  uint16
		opts     Options
		body     func(d uint16) []byte
		closed   bool
		want     uint32
		wantDial uint16 // the response's Dialect; 0 means the negotiated one
	}{
		{name: "3.0", dialect: Dialect300},
		{name: "3.0.2", dialect: Dialect302},
		{name: "3.0.2 signing required", dialect: Dialect302, opts: Options{SigningRequired: true}},
		{name: "bad answer", dialect: Dialect302, opts: Options{BadValidateNegotiate: true}, wantDial: Dialect202},
		{name: "3.1.1", dialect: Dialect311, closed: true},
		{name: "other dialect list", dialect: Dialect302, closed: true,
			body: func(d uint16) []byte { return validateBody(0x44, guid, 1, []uint16{Dialect300, d}, 1024) }},
		{name: "downgraded dialect", dialect: Dialect300, opts: Options{Dialects: []uint16{Dialect300, Dialect302}}, closed: true,
			body: func(uint16) []byte { return validateBody(0x44, guid, 1, []uint16{Dialect302}, 1024) }},
		{name: "no common dialect", dialect: Dialect302, opts: Options{Dialects: []uint16{Dialect302}}, closed: true,
			body: func(uint16) []byte { return validateBody(0x44, guid, 1, []uint16{0x0222}, 1024) }},
		{name: "other GUID", dialect: Dialect302, closed: true,
			body: func(d uint16) []byte { return validateBody(0x44, "client-guid-9999", 1, []uint16{d}, 1024) }},
		{name: "other SecurityMode", dialect: Dialect302, closed: true,
			body: func(d uint16) []byte { return validateBody(0x44, guid, 2, []uint16{d}, 1024) }},
		{name: "other Capabilities", dialect: Dialect302, closed: true,
			body: func(d uint16) []byte { return validateBody(0x04, guid, 1, []uint16{d}, 1024) }},
		{name: "small MaxOutputResponse", dialect: Dialect302, closed: true,
			body: func(d uint16) []byte { return validateBody(0x44, guid, 1, []uint16{d}, 23) }},
		{name: "short input", dialect: Dialect302, want: StatusInvalidParameter,
			body: func(d uint16) []byte { b := validateBody(0x44, guid, 1, []uint16{d}, 1024); return b[:56+20] }},
		{name: "dialects past the input", dialect: Dialect302, want: StatusInvalidParameter,
			body: func(d uint16) []byte {
				b := validateBody(0x44, guid, 1, []uint16{d}, 1024)
				le16.PutUint16(b[56+22:], 2)
				return b
			}},
		{name: "server without 3.x", dialect: Dialect210, opts: Options{Dialects: []uint16{Dialect210}}, want: StatusNotSupported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := userSession(t, tc.opts, tc.dialect, login{user: "alice", password: "Wonderland"})
			k.connect("Data")
			body := validateBody(0x44, guid, 1, []uint16{tc.dialect}, 1024)
			if tc.body != nil {
				body = tc.body(tc.dialect)
			}
			m := k.msg(CommandIoctl, body)
			if tc.closed {
				if _, err := k.c.Write(frame(m)); err != nil {
					t.Fatal(err)
				}
				expectClosed(t, k.c)
				return
			}
			r := decodeResp(t, roundTrip(t, k.c, m))
			if r.status != tc.want {
				t.Fatalf("status %#x, want %#x", r.status, tc.want)
			}
			checkSigned(t, k.signAlg, k.signKey, r.raw)
			if tc.want != 0 {
				return
			}
			b := r.body
			if len(b) != 48+24 || le16.Uint16(b) != 49 || le16.Uint32(b[4:]) != 0x00140204 || [16]byte(b[8:24]) != allFF ||
				le16.Uint32(b[24:]) != 112 || le16.Uint32(b[28:]) != 0 || le16.Uint32(b[32:]) != 112 || le16.Uint32(b[36:]) != 24 ||
				le16.Uint32(b[40:]) != 0 {
				t.Fatalf("IOCTL response %x", b)
			}
			out := b[48:]
			wantMode := uint16(1)
			if tc.opts.SigningRequired {
				wantMode = 3
			}
			wantDial := tc.wantDial
			if wantDial == 0 {
				wantDial = tc.dialect
			}
			// 2.2.32.6: the server's Capabilities, ServerGuid, SecurityMode
			// and Dialect as sent in the NEGOTIATE response.
			wantCaps := CapLargeMTU | CapEncryption
			if le16.Uint32(out) != wantCaps || !bytes.Equal(out[4:20], DefaultServerGUID[:]) ||
				le16.Uint16(out[20:]) != wantMode || le16.Uint16(out[22:]) != wantDial {
				t.Errorf("VALIDATE_NEGOTIATE_INFO response %x", out)
			}
			_ = s
		})
	}
}
