package wire

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func TestAppendNegotiateRequest(t *testing.T) {
	t.Parallel()
	salt := bytes.Repeat([]byte{0xAB}, 32)
	r := &NegotiateRequest{
		SecurityMode: SigningEnabled,
		Capabilities: CapLargeMTU | CapEncryption,
		ClientGUID:   [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Dialects:     []Dialect{Dialect202, Dialect210, Dialect300, Dialect302, Dialect311},
		Contexts: []NegotiateContext{
			PreauthContext(salt),
			EncryptionContext(CipherAES128GCM, CipherAES128CCM),
			NetnameContext("nas"),
			SigningContext(SigningAESGMAC, SigningAESCMAC),
		},
	}
	// Start the header at a non-zero base to prove offsets are measured
	// from the header, not from the buffer.
	const base = 4
	b := AppendHeader(make([]byte, base), &Header{Command: CmdNegotiate})
	b, err := AppendNegotiateRequest(b, base, r)
	if err != nil {
		t.Fatalf("AppendNegotiateRequest: %v", err)
	}
	msg := b[base:]
	body := msg[HeaderSize:]

	// Fixed part, MS-SMB2 section 2.2.3.
	checks := []struct {
		name      string
		got, want uint64
	}{
		{"StructureSize", uint64(le.Uint16(body)), 36},
		{"DialectCount", uint64(le.Uint16(body[2:])), 5},
		{"SecurityMode", uint64(le.Uint16(body[4:])), uint64(SigningEnabled)},
		{"Capabilities", uint64(le.Uint32(body[8:])), uint64(CapLargeMTU | CapEncryption)},
		{"NegotiateContextCount", uint64(le.Uint16(body[32:])), 4},
		{"Dialects[4]", uint64(le.Uint16(body[36+8:])), 0x0311},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", c.name, c.got, c.want)
		}
	}
	if !bytes.Equal(body[12:28], r.ClientGUID[:]) {
		t.Errorf("ClientGuid = % x", body[12:28])
	}

	// Contexts: first at the recorded offset, each 8-aligned from the
	// header, in order.
	off := int(le.Uint32(body[28:]))
	if off%8 != 0 || off < HeaderSize+36+10 {
		t.Fatalf("NegotiateContextOffset = %d", off)
	}
	for i, want := range r.Contexts {
		if off%8 != 0 {
			t.Errorf("context %d at offset %d, not 8-aligned", i, off)
		}
		typ, n := le.Uint16(msg[off:]), int(le.Uint16(msg[off+2:]))
		if typ != want.Type || !bytes.Equal(msg[off+8:off+8+n], want.Data) {
			t.Errorf("context %d = type %#x data % x, want %#x % x", i, typ, msg[off+8:off+8+n], want.Type, want.Data)
		}
		off = align8(off + 8 + n)
	}
	if end := len(msg); align8(end) != off {
		t.Errorf("message ends at %d, last context ends at %d", end, off)
	}
}

func TestContextData(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		c    NegotiateContext
		want []byte
	}{
		{"preauth", PreauthContext([]byte{9, 9}), []byte{1, 0, 2, 0, 1, 0, 9, 9}},
		{"encryption", EncryptionContext(CipherAES256GCM, CipherAES128CCM), []byte{2, 0, 4, 0, 1, 0}},
		{"signing", SigningContext(SigningAESCMAC), []byte{1, 0, 1, 0}},
		{"netname", NetnameContext("nä"), []byte{'n', 0, 0xE4, 0}},
	}
	for _, tt := range tests {
		if !bytes.Equal(tt.c.Data, tt.want) {
			t.Errorf("%s data = % x, want % x", tt.name, tt.c.Data, tt.want)
		}
	}
}

func TestAppendNegotiateRequestErrors(t *testing.T) {
	t.Parallel()
	hdr := AppendHeader(nil, &Header{})
	tests := []struct {
		name string
		b    []byte
		r    NegotiateRequest
	}{
		{"no dialects", hdr, NegotiateRequest{}},
		{"contexts without 3.1.1", hdr, NegotiateRequest{Dialects: []Dialect{Dialect302}, Contexts: []NegotiateContext{PreauthContext(nil)}}},
		{"body not after header", hdr[:10], NegotiateRequest{Dialects: []Dialect{Dialect202}}},
		{"oversized context", hdr, NegotiateRequest{Dialects: []Dialect{Dialect311}, Contexts: []NegotiateContext{{Type: 9, Data: make([]byte, 1<<16)}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := AppendNegotiateRequest(bytes.Clone(tt.b), 0, &tt.r); err == nil {
				t.Error("AppendNegotiateRequest succeeded, want an error")
			}
		})
	}
}

// response builds a NEGOTIATE response message by hand, following MS-SMB2
// section 2.2.4, so the decoder is not tested against its own encoder.
type response struct {
	dialect  Dialect
	secMode  uint16
	caps     uint32
	maxSize  uint32
	secBuf   []byte
	contexts []NegotiateContext
}

func (r response) bytes() []byte {
	b := AppendHeader(nil, &Header{Command: CmdNegotiate, Flags: FlagServerToRedir, Credits: 1})
	b = le.AppendUint16(b, 65)
	b = le.AppendUint16(b, r.secMode)
	b = le.AppendUint16(b, uint16(r.dialect))
	b = le.AppendUint16(b, uint16(len(r.contexts)))  //nolint:gosec // test values are small
	b = append(b, bytes.Repeat([]byte{0x5A}, 16)...) // ServerGuid
	b = le.AppendUint32(b, r.caps)
	for range 3 {
		b = le.AppendUint32(b, r.maxSize)
	}
	b = le.AppendUint64(b, 1) // SystemTime
	b = le.AppendUint64(b, 2) // ServerStartTime
	secOff := 0
	if len(r.secBuf) > 0 {
		secOff = HeaderSize + 64
	}
	b = le.AppendUint16(b, uint16(secOff))
	b = le.AppendUint16(b, uint16(len(r.secBuf))) //nolint:gosec // test values are small
	ctxField := len(b)
	b = le.AppendUint32(b, 0)
	b = append(b, r.secBuf...)
	if len(r.contexts) > 0 {
		b = pad8(b, 0)
		le.PutUint32(b[ctxField:], uint32(len(b))) //nolint:gosec // test values are small
		for i, c := range r.contexts {
			if i > 0 {
				b = pad8(b, 0)
			}
			b = le.AppendUint16(b, c.Type)
			b = le.AppendUint16(b, uint16(len(c.Data))) //nolint:gosec // test values are small
			b = le.AppendUint32(b, 0)
			b = append(b, c.Data...)
		}
	}
	return b
}

func TestDecodeNegotiateResponse(t *testing.T) {
	t.Parallel()
	salt := bytes.Repeat([]byte{7}, 32)
	full := response{
		dialect: Dialect311, secMode: SigningEnabled | SigningRequired, caps: CapLargeMTU, maxSize: 8 << 20,
		secBuf: []byte{0x60, 0x03, 1, 2, 3},
		contexts: []NegotiateContext{
			PreauthContext(salt), EncryptionContext(CipherAES128GCM), SigningContext(SigningAESGMAC),
		},
	}
	r, err := DecodeNegotiateResponse(full.bytes())
	if err != nil {
		t.Fatalf("DecodeNegotiateResponse: %v", err)
	}
	if r.Dialect != Dialect311 || r.SecurityMode != 3 || r.Capabilities != CapLargeMTU ||
		r.MaxReadSize != 8<<20 || r.MaxTransactSize != 8<<20 || r.MaxWriteSize != 8<<20 ||
		r.SystemTime != 1 || r.ServerStartTime != 2 || r.ServerGUID[0] != 0x5A {
		t.Errorf("fixed fields = %+v", r)
	}
	if !bytes.Equal(r.SecurityBuffer, full.secBuf) {
		t.Errorf("SecurityBuffer = % x, want % x", r.SecurityBuffer, full.secBuf)
	}
	if len(r.Contexts) != 3 {
		t.Fatalf("got %d contexts, want 3", len(r.Contexts))
	}
	algs, gotSalt, err := ParsePreauth(r.Contexts[0].Data)
	if err != nil || !slices.Equal(algs, []uint16{HashSHA512}) || !bytes.Equal(gotSalt, salt) {
		t.Errorf("ParsePreauth = %v, % x, %v", algs, gotSalt, err)
	}
	if ids, err := ParseIDList(r.Contexts[2].Data); err != nil || !slices.Equal(ids, []uint16{SigningAESGMAC}) {
		t.Errorf("ParseIDList(signing) = %v, %v", ids, err)
	}

	// Below 3.1.1 the count field is reserved and must be ignored.
	old := response{dialect: Dialect302, maxSize: 1 << 16}.bytes()
	le.PutUint16(old[HeaderSize+6:], 0xFFFF)
	le.PutUint32(old[HeaderSize+60:], 0xFFFFFFFF)
	if r, err := DecodeNegotiateResponse(old); err != nil || r.Contexts != nil {
		t.Errorf("3.0.2 response with junk reserved fields: %+v, %v", r, err)
	}
}

func TestDecodeNegotiateResponseErrors(t *testing.T) {
	t.Parallel()
	good := response{dialect: Dialect311, maxSize: 1 << 20, secBuf: []byte{1, 2, 3, 4},
		contexts: []NegotiateContext{PreauthContext(make([]byte, 32)), SigningContext(SigningAESCMAC)}}.bytes()
	mod := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(good)) }
	body := HeaderSize
	tests := []struct {
		name string
		msg  []byte
		want error
	}{
		{"header only", good[:HeaderSize], errShort},
		{"fixed part cut", good[:HeaderSize+63], errShort},
		{"StructureSize 64", mod(func(b []byte) []byte { b[body] = 64; return b }), ErrMalformed},
		{"security buffer past end", mod(func(b []byte) []byte { le.PutUint16(b[body+58:], 4000); return b }), errShort},
		{"security buffer inside fixed part", mod(func(b []byte) []byte { le.PutUint16(b[body+56:], 70); return b }), ErrMalformed},
		{"context offset unaligned", mod(func(b []byte) []byte { le.PutUint32(b[body+60:], le.Uint32(b[body+60:])+1); return b }), ErrMalformed},
		{"context offset in fixed part", mod(func(b []byte) []byte { le.PutUint32(b[body+60:], 64); return b }), ErrMalformed},
		{"context offset huge", mod(func(b []byte) []byte { le.PutUint32(b[body+60:], 0xFFFFFFF8); return b }), errShort},
		{"contexts overlap security buffer", mod(func(b []byte) []byte {
			le.PutUint16(b[body+58:], 16) // buffer now runs into the context list
			return b
		}), ErrMalformed},
		{"too many contexts", mod(func(b []byte) []byte { le.PutUint16(b[body+6:], maxNegotiateContexts+1); return b }), errTooMany},
		{"count beyond list", mod(func(b []byte) []byte { le.PutUint16(b[body+6:], 3); return b }), errShort},
		{"last context truncated", good[:len(good)-1], errShort},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := DecodeNegotiateResponse(tt.msg); !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseContextErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		parse func([]byte) error
		data  []byte
		want  error
	}{
		{"preauth empty", preauthErr, nil, errShort},
		{"preauth zero algorithms", preauthErr, []byte{0, 0, 0, 0}, ErrMalformed},
		{"preauth salt past end", preauthErr, []byte{1, 0, 9, 0, 1, 0, 1}, errShort},
		{"preauth many algorithms", preauthErr, []byte{0xFF, 0xFF, 0, 0}, errTooMany},
		{"ids empty list", idsErr, []byte{0, 0}, ErrMalformed},
		{"ids short", idsErr, []byte{2, 0, 1, 0}, errShort},
		{"ids too many", idsErr, []byte{0xFF, 0}, errTooMany},
		{"compression short", compErr, []byte{1, 0, 0, 0}, errShort},
		{"compression zero", compErr, []byte{0, 0, 0, 0, 0, 0, 0, 0}, ErrMalformed},
		{"compression ids short", compErr, []byte{2, 0, 0, 0, 0, 0, 0, 0, 1, 0}, errShort},
		{"rdma short", rdmaErr, []byte{1, 0, 0, 0}, errShort},
		{"rdma zero", rdmaErr, make([]byte, 8), ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := tt.parse(tt.data); !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
	if algs, flags, err := ParseCompression([]byte{1, 0, 0, 0, 1, 0, 0, 0, 2, 0}); err != nil || flags != 1 || !slices.Equal(algs, []uint16{2}) {
		t.Errorf("ParseCompression = %v, %v, %v", algs, flags, err)
	}
	if ids, err := ParseRDMATransforms([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 0}); err != nil || !slices.Equal(ids, []uint16{1}) {
		t.Errorf("ParseRDMATransforms = %v, %v", ids, err)
	}
}

func preauthErr(d []byte) error { _, _, err := ParsePreauth(d); return err }
func idsErr(d []byte) error     { _, err := ParseIDList(d); return err }
func compErr(d []byte) error    { _, _, err := ParseCompression(d); return err }
func rdmaErr(d []byte) error    { _, err := ParseRDMATransforms(d); return err }

func FuzzNegotiateResponse(f *testing.F) {
	f.Add(response{dialect: Dialect311, maxSize: 1 << 20, secBuf: []byte{1, 2},
		contexts: []NegotiateContext{PreauthContext(make([]byte, 32)), EncryptionContext(2), SigningContext(1)}}.bytes())
	f.Add(response{dialect: Dialect210, maxSize: 1 << 16}.bytes())
	f.Fuzz(func(t *testing.T, msg []byte) {
		r, err := DecodeNegotiateResponse(msg)
		if err != nil {
			return
		}
		if len(r.Contexts) > maxNegotiateContexts {
			t.Fatalf("context limit not enforced: %d contexts", len(r.Contexts))
		}
		for _, c := range r.Contexts {
			switch c.Type {
			case CtxPreauthIntegrity:
				_, _, _ = ParsePreauth(c.Data)
			case CtxEncryption, CtxSigning:
				_, _ = ParseIDList(c.Data)
			case CtxCompression:
				_, _, _ = ParseCompression(c.Data)
			case CtxRDMATransform:
				_, _ = ParseRDMATransforms(c.Data)
			}
		}
	})
}
