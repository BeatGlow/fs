package dcerpc

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

var srvsvc = SyntaxID{UUID: MustParseUUID("4b324fc8-1670-01d3-1278-5a47bf6ee188"), Version: 3}

func TestParseUUID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want string // wire bytes in hex
		err  bool
	}{
		// C706 Appendix I: NDR, and MS-SRVS section 2.1: srvsvc.
		{in: "8a885d04-1ceb-11c9-9fe8-08002b104860", want: "045d888aeb1cc9119fe808002b104860"},
		{in: "4B324FC8-1670-01D3-1278-5A47BF6EE188", want: "c84f324b7016d30112785a47bf6ee188"},
		{in: "8a885d04-1ceb-11c9-9fe8-08002b10486", err: true},
		{in: "8a885d04x1ceb-11c9-9fe8-08002b104860", err: true},
		{in: "8a885d04-1ceb-11c9-9fe8-08002b10486g", err: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			u, err := ParseUUID(tt.in)
			if (err != nil) != tt.err {
				t.Fatalf("err = %v", err)
			}
			if !tt.err && hex.EncodeToString(u[:]) != tt.want {
				t.Errorf("wire = %x, want %s", u, tt.want)
			}
		})
	}
	defer func() {
		if recover() == nil {
			t.Error("MustParseUUID did not panic")
		}
	}()
	MustParseUUID("x")
}

// script is a Transport that checks each PDU sent and answers with
// prepared chunks: answers[i] for the i-th Transceive, then reads.
type script struct {
	t     *testing.T
	sent  [][]byte
	calls [][][]byte // per Transceive: the first chunk, then chunks for Read
	cur   [][]byte
	err   error
}

func (s *script) Transceive(_ context.Context, pdu []byte) ([]byte, error) {
	s.sent = append(s.sent, append([]byte(nil), pdu...))
	if s.err != nil {
		return nil, s.err
	}
	if len(s.calls) == 0 {
		s.t.Fatal("unexpected Transceive")
	}
	s.cur, s.calls = s.calls[0], s.calls[1:]
	first := s.cur[0]
	s.cur = s.cur[1:]
	return first, nil
}

func (s *script) Read(context.Context) ([]byte, error) {
	if len(s.cur) == 0 {
		return nil, errors.New("read past the script")
	}
	b := s.cur[0]
	s.cur = s.cur[1:]
	return b, nil
}

// pdu builds a server PDU of type ptype with body after the common header.
func pdu(ptype, flags uint8, callID uint32, body []byte) []byte {
	b := appendHeader(nil, ptype, flags, callID)
	b = append(b, body...)
	b, _ = finish(b)
	return b
}

// bindAck returns a bind_ack body accepting NDR with the given sizes and
// secondary address.
func bindAck(xmit, recv uint16, secAddr string, result uint16, syntax SyntaxID) []byte {
	b := le.AppendUint16(nil, xmit)
	b = le.AppendUint16(b, recv)
	b = le.AppendUint32(b, 0x1234)
	b = le.AppendUint16(b, uint16(len(secAddr)+1)) //nolint:gosec // test strings are short
	b = append(b, secAddr...)
	b = append(b, 0)
	for (headerSize+len(b))%4 != 0 {
		b = append(b, 0)
	}
	b = append(b, 1, 0, 0, 0)
	b = le.AppendUint16(b, result)
	b = le.AppendUint16(b, 0)
	return appendSyntax(b, syntax)
}

func goodAck() []byte {
	return pdu(ptypeBindAck, pfcFirstFrag|pfcLastFrag, 1, bindAck(4280, 4280, `\PIPE\srvsvc`, 0, NDR))
}

func TestBindGolden(t *testing.T) {
	t.Parallel()
	s := &script{t: t, calls: [][][]byte{{goodAck()}}}
	c, err := Bind(t.Context(), s, srvsvc)
	if err != nil {
		t.Fatal(err)
	}
	// C706 section 12.6.4.3, offsets in comments.
	want := "05000b03" + "10000000" + "4800" + "0000" + "01000000" + // 0: common header, frag_length 72, call 1
		"0040" + "0040" + "00000000" + // 16: max_xmit_frag, max_recv_frag 16384, assoc_group_id
		"01000000" + "0000" + "0100" + // 24: one context; p_cont_id 0, one transfer syntax
		"c84f324b7016d30112785a47bf6ee188" + "03000000" + // 32: srvsvc v3.0
		"045d888aeb1cc9119fe808002b104860" + "02000000" // 52: NDR v2
	if got := hex.EncodeToString(s.sent[0]); got != want {
		t.Errorf("bind =\n%s\nwant\n%s", got, want)
	}
	if c.maxXmit != 4280 || c.maxRecv != 4280 || c.callID != 2 {
		t.Errorf("client = %+v", c)
	}
}

func TestBindRejects(t *testing.T) {
	t.Parallel()
	other := SyntaxID{UUID: MustParseUUID("71710533-beba-4937-8319-b5dbef9ccc36"), Version: 1}
	ack := func(body []byte) []byte { return pdu(ptypeBindAck, 3, 1, body) }
	tests := []struct {
		name   string
		chunks [][]byte
		want   error
		text   string
	}{
		{name: "rejected context", chunks: [][]byte{ack(bindAck(4280, 4280, "", 2, SyntaxID{}))}, want: ErrBindRejected},
		{name: "bind_nak", chunks: [][]byte{pdu(ptypeBindNak, 3, 1, []byte{4, 0, 0})}, want: ErrBindRejected, text: "reason 4"},
		{name: "other transfer syntax", chunks: [][]byte{ack(bindAck(4280, 4280, "", 0, other))}, want: ErrProtocol},
		{name: "tiny fragments", chunks: [][]byte{ack(bindAck(100, 4280, "", 0, NDR))}, want: ErrProtocol},
		{name: "wrong call id", chunks: [][]byte{pdu(ptypeBindAck, 3, 9, bindAck(4280, 4280, "", 0, NDR))}, want: ErrProtocol},
		{name: "response instead", chunks: [][]byte{pdu(ptypeResponse, 3, 1, make([]byte, 8))}, want: ErrProtocol},
		{name: "short bind_ack", chunks: [][]byte{ack([]byte{1, 2})}, want: ErrProtocol},
		{name: "secondary address overruns", chunks: [][]byte{ack([]byte{0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 0xff, 0})}, want: ErrProtocol},
		{name: "no results", chunks: [][]byte{ack([]byte{0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})}, want: ErrProtocol},
		{name: "split across reads", chunks: [][]byte{goodAck()[:5], goodAck()[5:30], goodAck()[30:]}},
		{name: "empty read", chunks: [][]byte{goodAck()[:5], {}}, want: ErrProtocol},
		{name: "frag_length too small", chunks: [][]byte{{5, 0, 12, 3, 0x10, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0}}, want: ErrProtocol},
		{name: "big-endian", chunks: [][]byte{func() []byte { b := goodAck(); b[4] = 0; return b }()}, want: ErrProtocol},
		{name: "version 4", chunks: [][]byte{func() []byte { b := goodAck(); b[0] = 4; return b }()}, want: ErrProtocol},
		{name: "auth verifier", chunks: [][]byte{func() []byte { b := goodAck(); b[10] = 8; return b }()}, want: ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Bind(t.Context(), &script{t: t, calls: [][][]byte{tt.chunks}}, srvsvc)
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Bind = %v", err)
				}
				return
			}
			if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("Bind = %v, want %v", err, tt.want)
			}
		})
	}
	s := &script{t: t, err: errors.New("pipe broken")}
	if _, err := Bind(t.Context(), s, srvsvc); err == nil || !strings.Contains(err.Error(), "pipe broken") {
		t.Errorf("Bind over a broken transport = %v", err)
	}
}

// response builds response fragment body: alloc_hint, context, cancel
// count, reserved, stub.
func response(stub []byte) []byte {
	b := le.AppendUint32(nil, uint32(len(stub))) //nolint:gosec // test stubs are short
	b = append(b, 0, 0, 0, 0)
	return append(b, stub...)
}

func TestCall(t *testing.T) {
	t.Parallel()
	stubA, stubB := bytes.Repeat([]byte{0xA}, 3000), bytes.Repeat([]byte{0xB}, 500)
	whole := append(append([]byte(nil), stubA...), stubB...)
	fragA := pdu(ptypeResponse, pfcFirstFrag, 2, response(stubA))
	fragB := pdu(ptypeResponse, pfcLastFrag, 2, response(stubB))
	single := pdu(ptypeResponse, pfcFirstFrag|pfcLastFrag, 2, response(stubB))
	fault := pdu(ptypeFault, 3, 2, append(response(nil), 2, 0, 1, 0x1c, 0, 0, 0, 0))
	tests := []struct {
		name   string
		chunks [][]byte
		want   []byte
		err    error
	}{
		{name: "one fragment", chunks: [][]byte{single}, want: stubB},
		{name: "two fragments", chunks: [][]byte{fragA, fragB}, want: whole},
		{name: "two fragments in one chunk", chunks: [][]byte{append(append([]byte(nil), fragA...), fragB...)}, want: whole},
		{name: "fault", chunks: [][]byte{fault}, err: &FaultError{}},
		{name: "fault too short", chunks: [][]byte{pdu(ptypeFault, 3, 2, make([]byte, 4))}, err: ErrProtocol},
		{name: "missing first flag", chunks: [][]byte{fragB}, err: ErrProtocol},
		{name: "first flag twice", chunks: [][]byte{fragA, fragA}, err: ErrProtocol},
		{name: "other call", chunks: [][]byte{pdu(ptypeResponse, 3, 7, response(nil))}, err: ErrProtocol},
		{name: "bind_ack instead", chunks: [][]byte{pdu(ptypeBindAck, 3, 2, response(nil))}, err: ErrProtocol},
		{name: "short response", chunks: [][]byte{pdu(ptypeResponse, 3, 2, []byte{1})}, err: ErrProtocol},
		{name: "other context", chunks: [][]byte{pdu(ptypeResponse, 3, 2, []byte{0, 0, 0, 0, 5, 0, 0, 0})}, err: ErrProtocol},
		{name: "trailing bytes", chunks: [][]byte{append(append([]byte(nil), single...), 5)}, err: ErrProtocol},
		// alloc_hint is above math.MaxInt32: it must not turn negative where
		// int has 32 bits.
		{name: "huge alloc_hint", chunks: [][]byte{pdu(ptypeResponse, 3, 2, append(le.AppendUint32(nil, 0xFFFFFFFF), append([]byte{0, 0, 0, 0}, stubB...)...))}, want: stubB},
		{name: "fragment over the negotiated size", chunks: [][]byte{pdu(ptypeResponse, 3, 2, response(make([]byte, 4300)))}, err: ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := &script{t: t, calls: [][][]byte{{goodAck()}, tt.chunks}}
			c, err := Bind(t.Context(), s, srvsvc)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.Call(t.Context(), 15, []byte{1, 2, 3, 4})
			if tt.err != nil {
				var fe *FaultError
				if errors.As(tt.err, &fe) {
					if !errors.As(err, &fe) || fe.Status != 0x1c010002 || !strings.Contains(err.Error(), "0x1c010002") {
						t.Errorf("Call = %v, want fault 0x1c010002", err)
					}
					return
				}
				if !errors.Is(err, tt.err) {
					t.Errorf("Call = %v, want %v", err, tt.err)
				}
				return
			}
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Fatalf("Call = %d bytes, %v", len(got), err)
			}
			// C706 section 12.6.4.9: request header, then the stub.
			wantReq := "05000003" + "10000000" + "1c00" + "0000" + "02000000" + "04000000" + "0000" + "0f00" + "01020304"
			if h := hex.EncodeToString(s.sent[1]); h != wantReq {
				t.Errorf("request =\n%s\nwant\n%s", h, wantReq)
			}
		})
	}
}

func TestCallLimits(t *testing.T) {
	t.Parallel()
	s := &script{t: t, calls: [][][]byte{{goodAck()}}}
	c, err := Bind(t.Context(), s, srvsvc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call(t.Context(), 15, make([]byte, 5000)); err == nil {
		t.Error("request larger than a fragment accepted")
	}
	c.pending = []byte{1}
	if _, err := c.Call(t.Context(), 15, nil); !errors.Is(err, ErrProtocol) {
		t.Errorf("call with unread bytes = %v", err)
	}
	c.pending = nil
	s.err = errors.New("gone")
	if _, err := c.Call(t.Context(), 15, nil); err == nil {
		t.Error("broken transport accepted")
	}

	// The stub limit holds however many fragments arrive.
	frag := pdu(ptypeResponse, pfcFirstFrag, 3, response(make([]byte, 4000)))
	more := pdu(ptypeResponse, 0, 3, response(make([]byte, 4000)))
	chunks := [][]byte{frag}
	for range MaxStub/4000 + 1 {
		chunks = append(chunks, more)
	}
	c2, err := Bind(t.Context(), &script{t: t, calls: [][][]byte{{goodAck()}, chunks}}, srvsvc)
	if err != nil {
		t.Fatal(err)
	}
	c2.callID = 3
	if _, err := c2.Call(t.Context(), 15, nil); !errors.Is(err, ErrProtocol) {
		t.Errorf("oversized response = %v", err)
	}
	if _, err := finish(make([]byte, 70000)); err == nil {
		t.Error("PDU over 64 KiB accepted")
	}
}

// TestCallFragmentFlood checks that a server cannot keep a call busy with
// fragments that carry nothing or next to nothing.
func TestCallFragmentFlood(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body []byte
	}{
		{"empty fragments", nil},
		{"one-byte fragments", []byte{1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			chunks := [][]byte{pdu(ptypeResponse, pfcFirstFrag, 2, response(tt.body))}
			more := pdu(ptypeResponse, 0, 2, response(tt.body))
			for range 10000 {
				chunks = append(chunks, more)
			}
			s := &script{t: t, calls: [][][]byte{{goodAck()}, chunks}}
			c, err := Bind(t.Context(), s, srvsvc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Call(t.Context(), 15, nil); !errors.Is(err, ErrProtocol) {
				t.Fatalf("Call = %v, want ErrProtocol", err)
			}
			if got := len(s.cur); got < 10000-maxFragments-1 {
				t.Errorf("%d chunks read, want at most %d", 10001-got, maxFragments)
			}
		})
	}
}

func TestNDR(t *testing.T) {
	t.Parallel()
	var e Encoder
	e.Uint16(7)
	e.Uint32(0xAABBCCDD) // aligned to 4 after the short
	e.Pointer(false)
	e.Pointer(true)
	e.String("hé")
	e.Pointer(true)
	e.String("")
	want := "0700" + "0000" + "ddccbbaa" + "00000000" + "01000000" +
		"03000000" + "00000000" + "03000000" + "6800" + "e900" + "0000" + // "hé" + NUL
		"0000" + "02000000" + // align, second referent id
		"01000000" + "00000000" + "01000000" + "0000"
	if got := hex.EncodeToString(e.Bytes()); got != want {
		t.Fatalf("encoded =\n%s\nwant\n%s", got, want)
	}
	d := NewDecoder(e.Bytes())
	if d.Uint16() != 7 || d.Uint32() != 0xAABBCCDD || d.Pointer() || !d.Pointer() || d.String(10) != "hé" ||
		!d.Pointer() || d.String(10) != "" || d.Err() != nil || d.Remaining() != 0 {
		t.Fatalf("decode round trip failed: %v", d.Err())
	}
	if d.Uint32() != 0 || d.Err() == nil {
		t.Error("read past the end did not fail")
	}

	str := func(maxCount, off, actual uint32, units ...uint16) []byte {
		b := le.AppendUint32(nil, maxCount)
		b = le.AppendUint32(b, off)
		b = le.AppendUint32(b, actual)
		for _, u := range units {
			b = le.AppendUint16(b, u)
		}
		return b
	}
	tests := []struct {
		name string
		in   []byte
		want string
		err  bool
	}{
		{name: "plain", in: str(3, 0, 3, 'a', 'b', 0), want: "ab"},
		{name: "no terminator", in: str(2, 0, 2, 'a', 'b'), want: "ab"},
		{name: "empty", in: str(0, 0, 0), want: ""},
		{name: "surrogate pair", in: str(3, 0, 3, 0xD83C, 0xDFB5, 0), want: "\U0001F3B5"},
		{name: "offset", in: str(3, 1, 2, 'a', 0), err: true},
		{name: "actual over max", in: str(1, 0, 2, 'a', 0), err: true},
		{name: "over the limit", in: str(20, 0, 20, make([]uint16, 20)...), err: true},
		{name: "count past the end", in: str(0xFFFFFFFF, 0, 0xFFFFFFFF), err: true},
		{name: "truncated counts", in: []byte{1, 0, 0, 0, 0}, err: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(tt.in)
			got := d.String(8)
			if (d.Err() != nil) != tt.err || (!tt.err && got != tt.want) {
				t.Errorf("String = %q, %v", got, d.Err())
			}
		})
	}
	d = NewDecoder([]byte{1, 2, 3})
	d.Uint16()
	d.Align(4)
	if d.Err() == nil {
		t.Error("alignment past the end accepted")
	}
}

// FuzzPDU feeds arbitrary server bytes to a bind and a call: neither may
// panic or return a stub larger than the input.
func FuzzPDU(f *testing.F) {
	f.Add(goodAck(), pdu(ptypeResponse, 3, 2, response([]byte("stub"))))
	f.Add(goodAck(), pdu(ptypeFault, 3, 2, make([]byte, 16)))
	f.Add([]byte{5, 0, 12, 3, 0x10, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0}, []byte{})
	f.Fuzz(func(t *testing.T, ack, resp []byte) {
		s := &fuzzTransport{answers: [][]byte{ack, resp}}
		c, err := Bind(context.Background(), s, srvsvc)
		if err != nil {
			return
		}
		out, err := c.Call(context.Background(), 15, nil)
		if err == nil && len(out) > len(resp) {
			t.Fatalf("stub of %d bytes from %d input bytes", len(out), len(resp))
		}
	})
}

type fuzzTransport struct{ answers [][]byte }

func (f *fuzzTransport) Transceive(context.Context, []byte) ([]byte, error) {
	if len(f.answers) == 0 {
		return nil, errors.New("done")
	}
	a := f.answers[0]
	f.answers = f.answers[1:]
	return a, nil
}

func (f *fuzzTransport) Read(context.Context) ([]byte, error) { return nil, errors.New("no more") }
