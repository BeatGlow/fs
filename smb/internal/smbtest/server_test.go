package smbtest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// The helpers below build requests and decode responses by hand from the
// [MS-SMB2] layouts, independently of the server code.

type testContext struct {
	typ  uint16
	data []byte
}

func preauthCtx(hashes ...uint16) testContext {
	d := binary.LittleEndian.AppendUint16(nil, u16(len(hashes)))
	d = binary.LittleEndian.AppendUint16(d, 4) // SaltLength
	for _, h := range hashes {
		d = binary.LittleEndian.AppendUint16(d, h)
	}
	d = append(d, 1, 2, 3, 4)
	return testContext{typ: 0x0001, data: d}
}

func idsCtx(typ uint16, ids ...uint16) testContext {
	d := binary.LittleEndian.AppendUint16(nil, u16(len(ids)))
	for _, id := range ids {
		d = binary.LittleEndian.AppendUint16(d, id)
	}
	return testContext{typ: typ, data: d}
}

type negReq struct {
	messageID uint64
	flags     uint32
	command   uint16
	dialects  []uint16
	caps      uint32
	contexts  []testContext

	// ctxOffsetDelta is added to the computed NegotiateContextOffset.
	ctxOffsetDelta int
}

func hdr(command uint16, flags uint32, messageID uint64) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], command)
	binary.LittleEndian.PutUint16(h[14:], 1) // CreditRequest
	binary.LittleEndian.PutUint32(h[16:], flags)
	binary.LittleEndian.PutUint64(h[24:], messageID)
	return h
}

// build encodes an SMB2 NEGOTIATE request (2.2.3) with header.
func (r negReq) build() []byte {
	m := hdr(r.command, r.flags, r.messageID)
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b[0:], 36)
	binary.LittleEndian.PutUint16(b[2:], u16(len(r.dialects)))
	binary.LittleEndian.PutUint16(b[4:], 1)
	binary.LittleEndian.PutUint32(b[8:], r.caps)
	copy(b[12:28], "client-guid-0123")
	m = append(m, b...)
	for _, d := range r.dialects {
		m = binary.LittleEndian.AppendUint16(m, d)
	}
	if !slices.Contains(r.dialects, 0x0311) {
		return m
	}
	for len(m)%8 != 0 {
		m = append(m, 0)
	}
	binary.LittleEndian.PutUint32(m[64+28:], uint32(len(m)+r.ctxOffsetDelta)) //nolint:gosec // test data is small
	binary.LittleEndian.PutUint16(m[64+32:], u16(len(r.contexts)))
	for i, c := range r.contexts {
		if i > 0 {
			for len(m)%8 != 0 {
				m = append(m, 0)
			}
		}
		m = binary.LittleEndian.AppendUint16(m, c.typ)
		m = binary.LittleEndian.AppendUint16(m, u16(len(c.data)))
		m = append(m, 0, 0, 0, 0)
		m = append(m, c.data...)
	}
	return m
}

// frame prepends the Direct TCP header (2.1): a zero byte and a 24-bit
// big-endian length.
func frame(msg []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...) //nolint:gosec // test messages are small
}

// u16 converts a small test length or count.
func u16(n int) uint16 {
	return uint16(n) //nolint:gosec // test data is small
}

func mustServer(t *testing.T, opts Options) *Server {
	t.Helper()
	s, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustDial(t *testing.T, s *Server) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatalf("Dial(%s): %v", s.Addr(), err)
	}
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// readFrame reads one Direct TCP frame and returns the SMB2 message.
func readFrame(c net.Conn) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return nil, err
	}
	if h[0] != 0 {
		return nil, errors.New("non-zero first transport byte")
	}
	msg := make([]byte, int(h[1])<<16|int(h[2])<<8|int(h[3]))
	_, err := io.ReadFull(c, msg)
	return msg, err
}

func roundTrip(t *testing.T, c net.Conn, msg []byte) []byte {
	t.Helper()
	if _, err := c.Write(frame(msg)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	resp, err := readFrame(c)
	if err != nil {
		t.Fatalf("reading response: %v", err)
	}
	if len(resp) < 64 {
		t.Fatalf("response is %d bytes, shorter than a header", len(resp))
	}
	return resp
}

// expectClosed checks that the server closes c without sending anything.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	var b [1]byte
	n, err := c.Read(b[:])
	// EOF, or a reset if the server closed with unread input.
	var ne net.Error
	if n != 0 || err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Errorf("Read after bad request = %d, %v; want 0 and EOF or a reset", n, err)
	}
}

type negResp struct {
	status      uint32
	flags       uint32
	command     uint16
	credits     uint16
	messageID   uint64
	sessionID   uint64
	mode        uint16
	dialect     uint16
	guid        [16]byte
	caps        uint32
	maxTransact uint32
	maxRead     uint32
	maxWrite    uint32
	systemTime  uint64
	secBuf      []byte
	ctxOffset   uint32
	contexts    []testContext
}

// parseResp decodes a NEGOTIATE response (2.2.4). It fails the test on any
// layout violation it can detect.
func parseResp(t *testing.T, m []byte) negResp {
	t.Helper()
	le := binary.LittleEndian
	r := negResp{
		status:    le.Uint32(m[8:]),
		command:   le.Uint16(m[12:]),
		credits:   le.Uint16(m[14:]),
		flags:     le.Uint32(m[16:]),
		messageID: le.Uint64(m[24:]),
		sessionID: le.Uint64(m[40:]),
	}
	if r.status != 0 {
		return r
	}
	b := m[64:]
	if len(b) < 64 {
		t.Fatalf("negotiate response body is %d bytes", len(b))
	}
	if got := le.Uint16(b); got != 65 {
		t.Errorf("StructureSize = %d, want 65", got)
	}
	r.mode = le.Uint16(b[2:])
	r.dialect = le.Uint16(b[4:])
	ctxCount := int(le.Uint16(b[6:]))
	copy(r.guid[:], b[8:24])
	r.caps = le.Uint32(b[24:])
	r.maxTransact = le.Uint32(b[28:])
	r.maxRead = le.Uint32(b[32:])
	r.maxWrite = le.Uint32(b[36:])
	r.systemTime = le.Uint64(b[40:])
	if st := le.Uint64(b[48:]); st != 0 {
		t.Errorf("ServerStartTime = %d, want 0", st)
	}
	off, n := int(le.Uint16(b[56:])), int(le.Uint16(b[58:]))
	if off+n > len(m) || (n > 0 && off < 128) {
		t.Fatalf("security buffer at %d+%d outside %d-byte message", off, n, len(m))
	}
	r.secBuf = m[off : off+n]
	r.ctxOffset = le.Uint32(b[60:])
	if r.dialect != 0x0311 {
		if r.ctxOffset != 0 {
			t.Errorf("NegotiateContextOffset = %d for dialect %#x, want 0", r.ctxOffset, r.dialect)
		}
		return r
	}
	p := int(r.ctxOffset)
	if p%8 != 0 || p < off+n {
		t.Fatalf("NegotiateContextOffset = %d, want 8-aligned and after the security buffer (%d)", p, off+n)
	}
	for i := range ctxCount {
		if i > 0 {
			p = (p + 7) &^ 7
		}
		if p+8 > len(m) {
			t.Fatalf("context %d header at %d outside %d-byte message", i, p, len(m))
		}
		dl := int(le.Uint16(m[p+2:]))
		if p+8+dl > len(m) {
			t.Fatalf("context %d data at %d+%d outside %d-byte message", i, p+8, dl, len(m))
		}
		r.contexts = append(r.contexts, testContext{typ: le.Uint16(m[p:]), data: m[p+8 : p+8+dl]})
		p += 8 + dl
	}
	if p != len(m) {
		t.Errorf("response has %d trailing bytes after the contexts", len(m)-p)
	}
	return r
}

func negotiate(t *testing.T, opts Options, req negReq) negResp {
	t.Helper()
	s := mustServer(t, opts)
	c := mustDial(t, s)
	return parseResp(t, roundTrip(t, c, req.build()))
}

func TestDialectSelection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		server     []uint16
		client     []uint16
		wantDial   uint16
		wantStatus uint32
	}{
		{name: "default_all", client: []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}, wantDial: 0x0311},
		{name: "client_order_ignored", client: []uint16{0x0311, 0x0202, 0x0300}, wantDial: 0x0311},
		{name: "client_202_only", client: []uint16{0x0202}, wantDial: 0x0202},
		{name: "client_up_to_302", client: []uint16{0x0202, 0x0210, 0x0300, 0x0302}, wantDial: 0x0302},
		{name: "server_up_to_300", server: []uint16{0x0202, 0x0210, 0x0300}, client: []uint16{0x0202, 0x0302, 0x0311}, wantDial: 0x0202},
		{name: "server_210_only", server: []uint16{0x0210}, client: []uint16{0x0202, 0x0210, 0x0311}, wantDial: 0x0210},
		{name: "unknown_client_dialects", client: []uint16{0x02ff, 0x0400, 0x0300}, wantDial: 0x0300},
		{name: "no_common", server: []uint16{0x0311}, client: []uint16{0x0202, 0x0210}, wantStatus: StatusNotSupported},
		{name: "no_dialects", client: nil, wantStatus: StatusInvalidParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := negReq{messageID: 7, dialects: tc.client, contexts: []testContext{preauthCtx(1)}}
			got := negotiate(t, Options{Dialects: tc.server}, req)
			if got.status != tc.wantStatus || got.dialect != tc.wantDial {
				t.Errorf("negotiate(server %#x, client %#x) = status %#x dialect %#x, want status %#x dialect %#x",
					tc.server, tc.client, got.status, got.dialect, tc.wantStatus, tc.wantDial)
			}
		})
	}
}

func TestNegotiateContexts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		opts        Options
		contexts    []testContext
		wantCipher  []byte // encryption context data; nil: no context
		wantSigning []byte // signing context data; nil: no context
	}{
		{
			name:        "preauth_only",
			contexts:    []testContext{preauthCtx(1)},
			wantCipher:  nil,
			wantSigning: nil,
		},
		{
			name:        "server_preference_wins",
			contexts:    []testContext{preauthCtx(1), idsCtx(2, 1, 2, 3, 4), idsCtx(8, 0, 1, 2)},
			wantCipher:  []byte{1, 0, 2, 0},
			wantSigning: []byte{1, 0, 2, 0},
		},
		{
			name:        "first_common",
			contexts:    []testContext{idsCtx(8, 0), idsCtx(2, 3, 1), preauthCtx(1)},
			wantCipher:  []byte{1, 0, 1, 0},
			wantSigning: []byte{1, 0, 0, 0},
		},
		{
			name:        "custom_preference",
			opts:        Options{Ciphers: []uint16{4, 3}, SigningAlgorithms: []uint16{0}},
			contexts:    []testContext{preauthCtx(1), idsCtx(2, 1, 2, 3, 4), idsCtx(8, 0, 1, 2)},
			wantCipher:  []byte{1, 0, 4, 0},
			wantSigning: []byte{1, 0, 0, 0},
		},
		{
			name:        "no_common_cipher_or_signing",
			opts:        Options{Ciphers: []uint16{4}, SigningAlgorithms: []uint16{2}},
			contexts:    []testContext{preauthCtx(1), idsCtx(2, 1), idsCtx(8, 0)},
			wantCipher:  []byte{1, 0, 0, 0},
			wantSigning: []byte{1, 0, 1, 0}, // 3.3.5.4: AES-CMAC
		},
		{
			name: "ignored_contexts",
			contexts: []testContext{
				preauthCtx(0x7777, 1),
				{typ: 0x0003, data: []byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 0}},
				{typ: 0x0005, data: []byte{'h', 0, 'o', 0}},
				{typ: 0x0006, data: []byte{1, 0, 0, 0}},
				{typ: 0x0007, data: []byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 0}},
				{typ: 0x0100},
				{typ: 0x4242, data: []byte{9}},
			},
			wantCipher:  nil,
			wantSigning: nil,
		},
		{
			name:        "secbuf_shifts_contexts",
			opts:        Options{SecurityBuffer: []byte("odd-length-token")[:13]},
			contexts:    []testContext{preauthCtx(1), idsCtx(2, 2)},
			wantCipher:  []byte{1, 0, 2, 0},
			wantSigning: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := negReq{dialects: []uint16{0x0202, 0x0311}, contexts: tc.contexts}
			got := negotiate(t, tc.opts, req)
			if got.status != 0 || got.dialect != 0x0311 {
				t.Fatalf("negotiate = status %#x dialect %#x, want success with 0x311", got.status, got.dialect)
			}
			var wantTypes []uint16
			wantTypes = append(wantTypes, 1)
			if tc.wantCipher != nil {
				wantTypes = append(wantTypes, 2)
			}
			if tc.wantSigning != nil {
				wantTypes = append(wantTypes, 8)
			}
			var gotTypes []uint16
			for _, c := range got.contexts {
				gotTypes = append(gotTypes, c.typ)
				switch c.typ {
				case 1:
					// HashAlgorithmCount 1, SaltLength 32, SHA-512, salt.
					if len(c.data) != 6+32 || !bytes.Equal(c.data[:6], []byte{1, 0, 32, 0, 1, 0}) {
						t.Errorf("preauth context data = %x, want count 1, salt length 32, SHA-512 and 32 salt bytes", c.data)
					}
				case 2:
					if !bytes.Equal(c.data, tc.wantCipher) {
						t.Errorf("encryption context data = %x, want %x", c.data, tc.wantCipher)
					}
				case 8:
					if !bytes.Equal(c.data, tc.wantSigning) {
						t.Errorf("signing context data = %x, want %x", c.data, tc.wantSigning)
					}
				}
			}
			if !slices.Equal(gotTypes, wantTypes) {
				t.Errorf("response context types = %#x, want %#x", gotTypes, wantTypes)
			}
			if !bytes.Equal(got.secBuf, tc.opts.SecurityBuffer) {
				t.Errorf("security buffer = %q, want %q", got.secBuf, tc.opts.SecurityBuffer)
			}
		})
	}
}

func TestSaltIsFresh(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{})
	req := negReq{dialects: []uint16{0x0311}, contexts: []testContext{preauthCtx(1)}}
	var salts [][]byte
	for range 2 {
		c := mustDial(t, s)
		r := parseResp(t, roundTrip(t, c, req.build()))
		if len(r.contexts) == 0 {
			t.Fatal("no negotiate contexts in 3.1.1 response")
		}
		salts = append(salts, r.contexts[0].data[6:])
	}
	if bytes.Equal(salts[0], salts[1]) {
		t.Errorf("two responses carry the same salt %x", salts[0])
	}
}

func TestNegotiateInvalid(t *testing.T) {
	t.Parallel()
	ok := []testContext{preauthCtx(1)}
	tests := []struct {
		name string
		req  negReq
		want uint32
	}{
		{name: "signed", req: negReq{flags: 0x8, dialects: []uint16{0x0202}}, want: StatusInvalidParameter},
		{name: "no_contexts", req: negReq{dialects: []uint16{0x0311}}, want: StatusInvalidParameter},
		{name: "two_preauth", req: negReq{dialects: []uint16{0x0311}, contexts: []testContext{preauthCtx(1), preauthCtx(1)}}, want: StatusInvalidParameter},
		{name: "two_encryption", req: negReq{dialects: []uint16{0x0311}, contexts: append(slices.Clone(ok), idsCtx(2, 1), idsCtx(2, 2))}, want: StatusInvalidParameter},
		{name: "two_signing", req: negReq{dialects: []uint16{0x0311}, contexts: append(slices.Clone(ok), idsCtx(8, 1), idsCtx(8, 2))}, want: StatusInvalidParameter},
		{name: "two_compression", req: negReq{dialects: []uint16{0x0311}, contexts: append(slices.Clone(ok), idsCtx(3, 1), idsCtx(3, 2))}, want: StatusInvalidParameter},
		{name: "two_rdma", req: negReq{dialects: []uint16{0x0311}, contexts: append(slices.Clone(ok), idsCtx(7, 1), idsCtx(7, 2))}, want: StatusInvalidParameter},
		{name: "no_sha512", req: negReq{dialects: []uint16{0x0311}, contexts: []testContext{preauthCtx(2)}}, want: StatusNoPreauthIntegrityHashOverlap},
		{name: "preauth_short", req: negReq{dialects: []uint16{0x0311}, contexts: []testContext{{typ: 1, data: []byte{1, 0}}}}, want: StatusInvalidParameter},
		{name: "preauth_salt_overrun", req: negReq{dialects: []uint16{0x0311}, contexts: []testContext{{typ: 1, data: []byte{1, 0, 9, 0, 1, 0}}}}, want: StatusInvalidParameter},
		{name: "encryption_short", req: negReq{dialects: []uint16{0x0311}, contexts: append(slices.Clone(ok), testContext{typ: 2, data: []byte{2, 0, 1, 0}})}, want: StatusInvalidParameter},
		{name: "signing_count_zero", req: negReq{dialects: []uint16{0x0311}, contexts: append(slices.Clone(ok), idsCtx(8))}, want: StatusInvalidParameter},
		{name: "misaligned_offset", req: negReq{dialects: []uint16{0x0311}, contexts: ok, ctxOffsetDelta: 2}, want: StatusInvalidParameter},
		{name: "offset_past_end", req: negReq{dialects: []uint16{0x0311}, contexts: ok, ctxOffsetDelta: 64}, want: StatusInvalidParameter},
		{name: "offset_inside_dialects", req: negReq{dialects: []uint16{0x0311}, contexts: ok, ctxOffsetDelta: -8}, want: StatusInvalidParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{})
			c := mustDial(t, s)
			resp := roundTrip(t, c, tc.req.build())
			if got := binary.LittleEndian.Uint32(resp[8:]); got != tc.want {
				t.Errorf("negotiate status = %#x, want %#x", got, tc.want)
			}
			if len(resp) != 64+9 || binary.LittleEndian.Uint16(resp[64:]) != 9 {
				t.Errorf("error response = %x, want a 64-byte header and a 9-byte ERROR body", resp)
			}
		})
	}
}

func TestNegotiateTruncatedBody(t *testing.T) {
	t.Parallel()
	full := negReq{dialects: []uint16{0x0202, 0x0210}}.build()
	tests := []struct {
		name string
		msg  []byte
	}{
		{name: "header_only", msg: full[:64]},
		{name: "short_fixed_part", msg: full[:64+20]},
		{name: "short_dialects", msg: full[:len(full)-1]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{})
			c := mustDial(t, s)
			resp := roundTrip(t, c, tc.msg)
			if got := binary.LittleEndian.Uint32(resp[8:]); got != StatusInvalidParameter {
				t.Errorf("negotiate status = %#x, want %#x", got, StatusInvalidParameter)
			}
		})
	}
}

func TestCapabilities(t *testing.T) {
	t.Parallel()
	all := uint32(0xff)
	tests := []struct {
		name    string
		server  uint32
		client  uint32
		dialect uint16
		want    uint32
	}{
		{name: "default_202", dialect: 0x0202, client: all, want: 0},
		{name: "default_210", dialect: 0x0210, client: all, want: CapLargeMTU},
		{name: "default_300", dialect: 0x0300, client: all, want: CapLargeMTU | CapEncryption},
		{name: "default_302_client_no_enc", dialect: 0x0302, client: 0, want: CapLargeMTU},
		{name: "default_311", dialect: 0x0311, client: all, want: CapLargeMTU},
		{name: "all_202", server: all, dialect: 0x0202, client: all, want: CapDFS},
		{name: "all_210", server: all, dialect: 0x0210, client: all, want: CapDFS | CapLeasing | CapLargeMTU},
		{name: "all_302", server: all, dialect: 0x0302, client: all, want: 0x7f},
		{name: "all_302_client_none", server: all, dialect: 0x0302, client: 0, want: CapDFS | CapLeasing | CapLargeMTU},
		{name: "all_311", server: all, dialect: 0x0311, client: all, want: 0xbf},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := negReq{dialects: []uint16{tc.dialect}, caps: tc.client, contexts: []testContext{preauthCtx(1)}}
			got := negotiate(t, Options{Capabilities: tc.server}, req)
			if got.caps != tc.want {
				t.Errorf("Capabilities(server %#x, client %#x, dialect %#x) = %#x, want %#x",
					tc.server, tc.client, tc.dialect, got.caps, tc.want)
			}
		})
	}
}

func TestNegotiateResponseFields(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		opts     Options
		wantMode uint16
		wantGUID [16]byte
		wantCred uint16
		wantMax  [3]uint32
	}{
		{
			name:     "defaults",
			wantMode: 1,
			wantGUID: DefaultServerGUID,
			wantCred: 1,
			wantMax:  [3]uint32{1 << 20, 1 << 20, 1 << 20},
		},
		{
			name: "custom",
			opts: Options{
				SigningRequired: true,
				ServerGUID:      [16]byte{1, 2, 3},
				Credits:         64,
				MaxTransactSize: 65536,
				MaxReadSize:     8 << 20,
				MaxWriteSize:    4096,
				SecurityBuffer:  []byte{0x60, 0x01, 0x02},
			},
			wantMode: 3,
			wantGUID: [16]byte{1, 2, 3},
			wantCred: 64,
			wantMax:  [3]uint32{65536, 8 << 20, 4096},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before := time.Now()
			got := negotiate(t, tc.opts, negReq{messageID: 0x1122334455, dialects: []uint16{0x0210}})
			after := time.Now()
			if got.status != 0 || got.command != 0 || got.flags != 1 || got.messageID != 0x1122334455 || got.sessionID != 0 {
				t.Errorf("header status %#x command %d flags %#x message ID %#x session ID %d, want 0, 0, 1, 0x1122334455, 0",
					got.status, got.command, got.flags, got.messageID, got.sessionID)
			}
			if got.credits != tc.wantCred {
				t.Errorf("CreditResponse = %d, want %d", got.credits, tc.wantCred)
			}
			if got.mode != tc.wantMode {
				t.Errorf("SecurityMode = %#x, want %#x", got.mode, tc.wantMode)
			}
			if got.guid != tc.wantGUID {
				t.Errorf("ServerGuid = %x, want %x", got.guid, tc.wantGUID)
			}
			if gotMax := [3]uint32{got.maxTransact, got.maxRead, got.maxWrite}; gotMax != tc.wantMax {
				t.Errorf("max transact/read/write = %d, want %d", gotMax, tc.wantMax)
			}
			if !bytes.Equal(got.secBuf, tc.opts.SecurityBuffer) {
				t.Errorf("security buffer = %x, want %x", got.secBuf, tc.opts.SecurityBuffer)
			}
			// FILETIME: 100 ns units since 1601; allow for clock granularity.
			lo, hi := fileTimeOf(before)-1e7, fileTimeOf(after)+1e7
			if got.systemTime < lo || got.systemTime > hi {
				t.Errorf("SystemTime = %d, want between %d and %d", got.systemTime, lo, hi)
			}
		})
	}
}

func fileTimeOf(t time.Time) uint64 {
	return uint64(t.Unix())*1e7 + uint64(t.Nanosecond()/100) + 11644473600*1e7 //nolint:gosec // times after 1970
}

func TestStatusFault(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{Status: 0xC0000022, Credits: 3})
	c := mustDial(t, s)
	req := negReq{messageID: 5, dialects: []uint16{0x0202}}.build()
	for i := range 2 { // the connection stays unnegotiated
		resp := roundTrip(t, c, req)
		le := binary.LittleEndian
		if st, fl, mid, cr := le.Uint32(resp[8:]), le.Uint32(resp[16:]), le.Uint64(resp[24:]), le.Uint16(resp[14:]); st != 0xC0000022 || fl != 1 || mid != 5 || cr != 3 {
			t.Errorf("attempt %d: status %#x flags %#x message ID %d credits %d, want 0xc0000022, 1, 5, 3", i+1, st, fl, mid, cr)
		}
		wantBody := []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}
		if !bytes.Equal(resp[64:], wantBody) {
			t.Errorf("attempt %d: ERROR body = %x, want %x", i+1, resp[64:], wantBody)
		}
	}
}

func TestMutateFault(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var seen []byte
	s := mustServer(t, Options{Mutate: func(resp []byte) []byte {
		mu.Lock()
		seen = bytes.Clone(resp)
		mu.Unlock()
		return resp[:70]
	}})
	c := mustDial(t, s)
	resp := roundTrip(t, c, negReq{messageID: 9, dialects: []uint16{0x0202}}.build())
	if len(resp) != 70 {
		t.Errorf("mutated response is %d bytes, want 70", len(resp))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 128 || !bytes.Equal(seen[:4], []byte("\xfeSMB")) || binary.LittleEndian.Uint16(seen[64:]) != 65 {
		t.Errorf("Mutate got %x, want a 128-byte negotiate response without transport header", seen)
	}
	if !bytes.Equal(resp, seen[:70]) {
		t.Errorf("sent %x, want the first 70 bytes Mutate returned", resp)
	}
}

func TestRawResponse(t *testing.T) {
	t.Parallel()
	raw := []byte{0, 0, 0, 3, 0xaa, 0xbb, 0xcc}
	s := mustServer(t, Options{RawResponse: raw, Mutate: func([]byte) []byte { panic("Mutate called") }})
	c := mustDial(t, s)
	if _, err := c.Write(frame(negReq{dialects: []uint16{0x0202}}.build())); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(raw))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("reading raw response: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("response = %x, want %x", got, raw)
	}
}

func TestOtherCommandAfterNegotiate(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{Credits: 2})
	c := mustDial(t, s)
	neg := negReq{messageID: 0, dialects: []uint16{0x0311}, contexts: []testContext{preauthCtx(1)}}.build()
	roundTrip(t, c, neg)
	sess := append(hdr(1, 0, 1), make([]byte, 25)...)
	create := append(hdr(5, 0, 2), make([]byte, 57)...)
	// A zeroed SESSION_SETUP has StructureSize 0 (3.3.5.2.6); a CREATE
	// without a session names no session (3.3.5.2.9).
	for _, tc := range []struct {
		req  []byte
		want uint32
	}{{sess, StatusInvalidParameter}, {create, StatusUserSessionDeleted}} {
		req := tc.req
		resp := roundTrip(t, c, req)
		le := binary.LittleEndian
		cmd, mid := le.Uint16(req[12:]), le.Uint64(req[24:])
		if st, gotCmd, gotMid, fl := le.Uint32(resp[8:]), le.Uint16(resp[12:]), le.Uint64(resp[24:]), le.Uint32(resp[16:]); st != tc.want || gotCmd != cmd || gotMid != mid || fl != 1 {
			t.Errorf("response to command %d = status %#x command %d message ID %d flags %#x, want %#x, %d, %d, 1",
				cmd, st, gotCmd, gotMid, fl, tc.want, cmd, mid)
		}
		if !bytes.Equal(resp[64:], []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}) {
			t.Errorf("ERROR body for command %d = %x", cmd, resp[64:])
		}
	}

	got := s.Requests()
	want := []Request{{Command: 0, MessageID: 0, Raw: neg}, {Command: 1, MessageID: 1, Raw: sess}, {Command: 5, MessageID: 2, Raw: create}}
	if len(got) != len(want) {
		t.Fatalf("Requests() has %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Command != want[i].Command || got[i].MessageID != want[i].MessageID || !bytes.Equal(got[i].Raw, want[i].Raw) {
			t.Errorf("Requests()[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	// The returned slice is a copy.
	got[0].Raw[0] = 0
	if s.Requests()[0].Raw[0] != 0xfe {
		t.Error("modifying the result of Requests() changed the server's log")
	}
}

func TestDisconnectWithoutReply(t *testing.T) {
	t.Parallel()
	neg := negReq{dialects: []uint16{0x0202}}.build()
	tests := []struct {
		name    string
		before  [][]byte // answered requests
		bad     []byte
		wantLog []uint16
	}{
		{name: "command_before_negotiate", bad: hdr(1, 0, 0), wantLog: []uint16{1}},
		{name: "second_negotiate", before: [][]byte{neg}, bad: neg, wantLog: []uint16{0, 0}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{})
			c := mustDial(t, s)
			for _, m := range tc.before {
				roundTrip(t, c, m)
			}
			if _, err := c.Write(frame(tc.bad)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			expectClosed(t, c)
			var gotLog []uint16
			for _, r := range s.Requests() {
				gotLog = append(gotLog, r.Command)
			}
			if !slices.Equal(gotLog, tc.wantLog) {
				t.Errorf("logged commands = %v, want %v", gotLog, tc.wantLog)
			}
		})
	}
}

func TestBadFrames(t *testing.T) {
	t.Parallel()
	good := negReq{dialects: []uint16{0x0202}}.build()
	with := func(off int, v byte) []byte {
		m := bytes.Clone(good)
		m[off] = v
		return frame(m)
	}
	tests := []struct {
		name string
		data []byte
	}{
		{name: "nonzero_first_byte", data: append([]byte{0x85, 0, 0, 0}, good...)},
		{name: "too_long", data: []byte{0, 0x10, 0, 1}},
		{name: "shorter_than_header", data: frame(good[:63])},
		{name: "smb1_protocol_id", data: with(0, 0xff)},
		{name: "bad_structure_size", data: with(4, 65)},
		{name: "response_flag", data: with(16, 1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{})
			c := mustDial(t, s)
			if _, err := c.Write(tc.data); err != nil {
				t.Fatalf("Write: %v", err)
			}
			expectClosed(t, c)
			if n := len(s.Requests()); n != 0 {
				t.Errorf("Requests() has %d entries after a bad frame, want 0", n)
			}
		})
	}
}

func TestConcurrentConnections(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{})
	const n = 8
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			c, err := net.Dial("tcp", s.Addr())
			if err != nil {
				t.Errorf("Dial: %v", err)
				return
			}
			defer c.Close() //nolint:errcheck // test
			if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Errorf("SetDeadline: %v", err)
				return
			}
			req := negReq{messageID: uint64(i), dialects: []uint16{0x0300}} //nolint:gosec // i < 8
			if _, err := c.Write(frame(req.build())); err != nil {
				t.Errorf("Write: %v", err)
				return
			}
			if _, err := readFrame(c); err != nil {
				t.Errorf("readFrame: %v", err)
			}
		})
	}
	wg.Wait()
	var ids []uint64
	for _, r := range s.Requests() {
		ids = append(ids, r.MessageID)
	}
	slices.Sort(ids)
	if want := []uint64{0, 1, 2, 3, 4, 5, 6, 7}; !slices.Equal(ids, want) {
		t.Errorf("logged message IDs = %v, want %v", ids, want)
	}
}

func TestClose(t *testing.T) {
	t.Parallel()
	s, err := NewServer(Options{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addr := s.Addr()
	// One connection mid-frame, one idle and one negotiated.
	var conns []net.Conn
	for range 3 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer c.Close() //nolint:errcheck // test
		if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}
		conns = append(conns, c)
	}
	if _, err := conns[0].Write([]byte{0, 0, 1}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	roundTrip(t, conns[2], negReq{dialects: []uint16{0x0202}}.build())

	// Close waits for every connection goroutine (sync.WaitGroup), so once
	// it returns all of them have exited and closed their sockets.
	done := make(chan error)
	go func() { done <- s.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("first Close() = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close() did not return")
	}
	for i, c := range conns {
		if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Errorf("connection %d: Read after Close = %d, %v; want 0 and an error", i, n, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close() = %v, want nil", err)
	}
}

func TestNewServerOptions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		opts    Options
		wantErr bool
	}{
		{name: "zero", opts: Options{}},
		{name: "unknown_dialect", opts: Options{Dialects: []uint16{0x02ff}}, wantErr: true},
		{name: "huge_security_buffer", opts: Options{SecurityBuffer: make([]byte, 1<<16)}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, err := NewServer(tc.opts)
			if err == nil {
				_ = s.Close()
			}
			if (err != nil) != tc.wantErr {
				t.Errorf("NewServer(%s) error = %v, want error %t", tc.name, err, tc.wantErr)
			}
		})
	}
}

// TestDropConnections checks that DropConnections ends open connections
// while the server keeps accepting new ones.
func TestDropConnections(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{})
	k := dialClient(t, s, 0x0311)
	if n := s.DropConnections(); n != 1 {
		t.Errorf("DropConnections = %d, want 1", n)
	}
	_ = k.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := k.c.Read(make([]byte, 1)); err == nil {
		t.Error("the dropped connection still reads")
	}
	dialClient(t, s, 0x0311) // a new connection negotiates
}
