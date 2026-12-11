package smbtest

import (
	"bytes"
	"encoding/hex"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// This file is a test-side DCE/RPC client ([C706] 12.6) and NDR codec
// ([C706] 14) for NetrShareEnum ([MS-SRVS] 3.1.4.8), written from the
// specifications separately from rpc.go and ndr.go, and the tests of the
// RPC layer that do not need a connection.

// UUIDs and versions of the syntaxes the tests use.
const (
	tSrvsvcUUID = "4b324fc8-1670-01d3-1278-5a47bf6ee188" // [MS-SRVS] 1.9, version 3.0
	tNDRUUID    = "8a885d04-1ceb-11c9-9fe8-08002b104860" // [C706] Appendix I, version 2
	tNDR64UUID  = "71710533-beba-4937-8319-b5dbef9ccc36" // [MS-RPCE] 2.2.5, version 1
	tLsarpcUUID = "12345778-1234-abcd-ef00-0123456789ab" // some other interface
)

// tSyntax encodes a p_syntax_id_t with little-endian drep: the UUID's
// time_low, time_mid and time_hi_and_version little-endian, the other
// eight octets as written, then if_version with the major version in the
// low 16 bits.
func tSyntax(t testing.TB, uuid string, major, minor uint16) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil || len(raw) != 16 {
		t.Fatalf("bad UUID %q", uuid)
	}
	b := []byte{raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6]}
	b = append(b, raw[8:]...)
	b = le16.AppendUint16(b, major)
	return le16.AppendUint16(b, minor)
}

// tCtx is one presentation context of a bind.
type tCtx struct {
	id        uint16
	abstract  []byte
	transfers [][]byte
}

// tHeader is the common header of a PDU ([C706] 12.6.3.1) with
// little-endian drep; frag_length is set by tFinish.
func tHeader(ptype, flags byte, callID uint32) []byte {
	b := []byte{5, 0, ptype, flags, 0x10, 0, 0, 0, 0, 0, 0, 0}
	return le16.AppendUint32(b, callID)
}

func tFinish(b []byte) []byte {
	le16.PutUint16(b[8:], u16(len(b)))
	return b
}

// tBind builds a bind (ptype 11) or alter_context (14) PDU ([C706]
// 12.6.4.3).
func tBind(ptype byte, callID uint32, maxXmit, maxRecv uint16, ctxs ...tCtx) []byte {
	b := tHeader(ptype, 3, callID)
	b = le16.AppendUint16(b, maxXmit)
	b = le16.AppendUint16(b, maxRecv)
	b = le16.AppendUint32(b, 0)             // assoc_group_id: a new group
	b = append(b, byte(len(ctxs)), 0, 0, 0) //nolint:gosec // test lists are short
	for _, c := range ctxs {
		b = le16.AppendUint16(b, c.id)
		b = append(b, byte(len(c.transfers)), 0) //nolint:gosec // test lists are short
		b = append(b, c.abstract...)
		for _, ts := range c.transfers {
			b = append(b, ts...)
		}
	}
	return tFinish(b)
}

// tSrvsvcBind binds context 0 to srvsvc 3.0 with NDR 2.0.
func tSrvsvcBind(t *testing.T, callID uint32, maxRecv uint16) []byte {
	t.Helper()
	return tBind(11, callID, 4280, maxRecv, tCtx{
		abstract:  tSyntax(t, tSrvsvcUUID, 3, 0),
		transfers: [][]byte{tSyntax(t, tNDRUUID, 2, 0)},
	})
}

// tRequest builds a request PDU ([C706] 12.6.4.9) without an object UUID.
func tRequest(callID uint32, flags byte, ctxID, opnum uint16, stub []byte) []byte {
	b := tHeader(0, flags, callID)
	b = le16.AppendUint32(b, u32(len(stub))) // alloc_hint
	b = le16.AppendUint16(b, ctxID)
	b = le16.AppendUint16(b, opnum)
	return tFinish(append(b, stub...))
}

// tEnumStub encodes the NetrShareEnum input parameters: ServerName (a
// unique pointer to a conformant varying string, null when server is
// empty), SHARE_ENUM_STRUCT {Level, union tag, pointer to an empty
// container}, the deferred container {EntriesRead 0, Buffer null},
// PreferedMaximumLength and ResumeHandle (a unique pointer to 0, or null).
func tEnumStub(server string, level uint32, resume bool) []byte {
	var b []byte
	put := func(v uint32) {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		b = le16.AppendUint32(b, v)
	}
	if server == "" {
		put(0)
	} else {
		n := u32(len(utf16.Encode([]rune(server))) + 1)
		put(1) // referent ID
		put(n)
		put(0)
		put(n)
		b = append(b, u16le(server)...)
		b = append(b, 0, 0)
	}
	put(level)
	put(level)
	put(2) // pointer to the container
	put(0) // EntriesRead
	put(0) // Buffer
	put(0xFFFFFFFF)
	if resume {
		put(3)
		put(0)
	} else {
		put(0)
	}
	return b
}

// tPDU is a decoded PDU.
type tPDU struct {
	raw        []byte
	ptype      byte
	flags      byte
	callID     uint32
	allocHint  uint32 // request, response, fault
	ctxID      uint16 // response, fault
	status     uint32 // fault
	stub       []byte // response
	reason     uint16 // bind_nak
	maxXmit    uint16 // bind_ack, alter_context_resp
	maxRecv    uint16
	group      uint32
	secAddr    string
	results    [][2]uint16 // result and reason per context
	resultSyns [][]byte
}

// tDecodePDU checks the common header of a server PDU and decodes the
// fields of its type.
func tDecodePDU(t *testing.T, b []byte) tPDU {
	t.Helper()
	if len(b) < 16 || b[0] != 5 || b[1] != 0 || !bytes.Equal(b[4:8], []byte{0x10, 0, 0, 0}) {
		t.Fatalf("PDU %x: want version 5.0 and little-endian drep", b)
	}
	if n := int(le16.Uint16(b[8:])); n != len(b) {
		t.Fatalf("frag_length %d, PDU %d bytes", n, len(b))
	}
	if le16.Uint16(b[10:]) != 0 {
		t.Fatalf("auth_length %d", le16.Uint16(b[10:]))
	}
	p := tPDU{raw: b, ptype: b[2], flags: b[3], callID: le16.Uint32(b[12:])}
	switch p.ptype {
	case 2:
		if len(b) < 24 {
			t.Fatalf("response PDU %x too short", b)
		}
		p.allocHint, p.ctxID, p.stub = le16.Uint32(b[16:]), le16.Uint16(b[20:]), b[24:]
	case 3:
		if len(b) != 32 {
			t.Fatalf("fault PDU %x: want 32 bytes", b)
		}
		p.allocHint, p.ctxID, p.status = le16.Uint32(b[16:]), le16.Uint16(b[20:]), le16.Uint32(b[24:])
	case 13:
		p.reason = le16.Uint16(b[16:])
		if !bytes.Equal(b[18:], []byte{1, 5, 0}) {
			t.Errorf("bind_nak versions %x, want 5.0 only", b[18:])
		}
	case 12, 15:
		p.maxXmit, p.maxRecv, p.group = le16.Uint16(b[16:]), le16.Uint16(b[18:]), le16.Uint32(b[20:])
		n := int(le16.Uint16(b[24:]))
		off := 26 + n
		if n > 0 {
			if b[off-1] != 0 {
				t.Errorf("sec_addr %q is not NUL-terminated", b[26:off])
			}
			p.secAddr = string(b[26 : off-1])
		}
		off = (off + 3) &^ 3
		count := int(b[off])
		off += 4
		if len(b) != off+24*count {
			t.Fatalf("bind_ack with %d results is %d bytes, want %d", count, len(b), off+24*count)
		}
		for i := range count {
			r := b[off+24*i:]
			p.results = append(p.results, [2]uint16{le16.Uint16(r), le16.Uint16(r[2:])})
			p.resultSyns = append(p.resultSyns, r[4:24])
		}
	}
	return p
}

// tReassemble checks that pdus are the fragments of one response to
// callID ([C706] 12.6.2) and returns the stub data.
func tReassemble(t *testing.T, pdus [][]byte, callID uint32, maxFrag int) []byte {
	t.Helper()
	var stub []byte
	for i, raw := range pdus {
		if len(raw) > maxFrag {
			t.Errorf("fragment %d is %d bytes, over %d", i, len(raw), maxFrag)
		}
		p := tDecodePDU(t, raw)
		if p.ptype != 2 || p.callID != callID {
			t.Fatalf("fragment %d: ptype %d call %d, want a response to call %d", i, p.ptype, p.callID, callID)
		}
		wantFlags := byte(0)
		if i == 0 {
			wantFlags |= 1
		}
		if i == len(pdus)-1 {
			wantFlags |= 2
		}
		if p.flags != wantFlags {
			t.Errorf("fragment %d flags %#x, want %#x", i, p.flags, wantFlags)
		}
		if i < len(pdus)-1 && len(p.stub)%8 != 0 {
			t.Errorf("fragment %d carries %d stub bytes, not a multiple of 8", i, len(p.stub))
		}
		stub = append(stub, p.stub...)
	}
	// alloc_hint of the first fragment is the whole stub.
	if first := tDecodePDU(t, pdus[0]); int(first.allocHint) != len(stub) {
		t.Errorf("alloc_hint %d, stub %d bytes", first.allocHint, len(stub))
	}
	return stub
}

// tEnum is a decoded NetrShareEnum response.
type tEnum struct {
	level     uint32
	container bool // the union arm is not null
	shares    []ShareInfo
	total     uint32
	resume    bool // ResumeHandle is not null
	resumeVal uint32
	status    uint32
}

// tNDR reads an NDR stream, failing the test on overruns.
type tNDR struct {
	t   *testing.T
	b   []byte
	off int
}

func (r *tNDR) u32() uint32 {
	r.t.Helper()
	r.off = (r.off + 3) &^ 3
	if r.off+4 > len(r.b) {
		r.t.Fatalf("NDR stream of %d bytes ends before offset %d", len(r.b), r.off+4)
	}
	v := le16.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

func (r *tNDR) str() string {
	r.t.Helper()
	maxCount, offset, actual := r.u32(), r.u32(), r.u32()
	if offset != 0 || actual != maxCount || actual == 0 {
		r.t.Fatalf("string counts max %d offset %d actual %d", maxCount, offset, actual)
	}
	if r.off+2*int(actual) > len(r.b) {
		r.t.Fatalf("string of %d characters overruns the stream", actual)
	}
	u := make([]uint16, actual)
	for i := range u {
		u[i] = le16.Uint16(r.b[r.off+2*i:])
	}
	r.off += 2 * int(actual)
	if u[len(u)-1] != 0 {
		r.t.Fatalf("string %v is not terminated", u)
	}
	return string(utf16.Decode(u[:len(u)-1]))
}

// tDecodeEnum decodes the NetrShareEnum output parameters for any level,
// reading a level 1 container's entries.
func tDecodeEnum(t *testing.T, stub []byte) tEnum {
	t.Helper()
	r := &tNDR{t: t, b: stub}
	var e tEnum
	e.level = r.u32()
	if tag := r.u32(); tag != e.level {
		t.Fatalf("union tag %d, Level %d", tag, e.level)
	}
	if r.u32() != 0 {
		e.container = true
		n := r.u32()
		if r.u32() != 0 {
			if maxCount := r.u32(); maxCount != n {
				t.Fatalf("array maximum count %d, EntriesRead %d", maxCount, n)
			}
			type ent struct {
				name, remark bool
				typ          uint32
			}
			ents := make([]ent, n)
			for i := range ents {
				ents[i].name = r.u32() != 0
				ents[i].typ = r.u32()
				ents[i].remark = r.u32() != 0
			}
			for _, x := range ents {
				s := ShareInfo{Type: x.typ}
				if !x.name || !x.remark {
					t.Fatalf("null string pointer in %+v", x)
				}
				s.Name = r.str()
				s.Remark = r.str()
				e.shares = append(e.shares, s)
			}
		} else if n != 0 {
			t.Fatalf("EntriesRead %d with a null Buffer", n)
		}
	}
	e.total = r.u32()
	if r.u32() != 0 {
		e.resume = true
		e.resumeVal = r.u32()
	}
	e.status = r.u32()
	if r.off != len(stub) {
		t.Errorf("%d bytes after the return value", len(stub)-r.off)
	}
	return e
}

// tHandler returns the RPC handler a pipe of a server with opts uses.
func tHandler(t *testing.T, opts Options) *rpcHandler {
	t.Helper()
	o, err := opts.resolved()
	if err != nil {
		t.Fatal(err)
	}
	return &rpcHandler{shares: o.shareList(), newGroup: func() uint32 { return 0x1234 }, maxFrag: o.RPCMaxFrag}
}

func TestBindAckGolden(t *testing.T) {
	t.Parallel()
	var st rpcState
	bind := tBind(11, 1, 4280, 4280,
		tCtx{id: 0, abstract: tSyntax(t, tSrvsvcUUID, 3, 0), transfers: [][]byte{tSyntax(t, tNDR64UUID, 1, 0)}},
		tCtx{id: 1, abstract: tSyntax(t, tSrvsvcUUID, 3, 0), transfers: [][]byte{tSyntax(t, tNDRUUID, 2, 0)}},
	)
	out := st.handle(tHandler(t, Options{}), bind)
	want := []byte{
		// 0: rpc_vers 5, minor 0, PTYPE bind_ack, PFC_FIRST_FRAG|PFC_LAST_FRAG,
		// drep little-endian ASCII IEEE.
		0x05, 0x00, 0x0c, 0x03, 0x10, 0x00, 0x00, 0x00,
		// 8: frag_length 92, auth_length 0, call_id 1.
		0x5c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
		// 16: max_xmit_frag 4280, max_recv_frag 4280, assoc_group_id 0x1234.
		0xb8, 0x10, 0xb8, 0x10, 0x34, 0x12, 0x00, 0x00,
		// 24: sec_addr: length 13 counting the NUL, "\PIPE\srvsvc", NUL
		// (ends at 39), then one byte of pad2 to offset 40.
		0x0d, 0x00, '\\', 'P', 'I', 'P', 'E', '\\', 's', 'r', 'v', 's', 'v', 'c', 0x00,
		0x00,
		// 40: n_results 2, reserved.
		0x02, 0x00, 0x00, 0x00,
		// 44: context 0 (NDR64 only): provider_rejection,
		// proposed_transfer_syntaxes_not_supported, a nil syntax.
		0x02, 0x00, 0x02, 0x00,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		// 68: context 1: acceptance, reason 0, NDR
		// 8a885d04-1ceb-11c9-9fe8-08002b104860 version 2.
		0x00, 0x00, 0x00, 0x00,
		0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
		0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
		0x02, 0x00, 0x00, 0x00,
	}
	if len(out) != 1 || !bytes.Equal(out[0], want) {
		t.Fatalf("bind_ack\n got %x\nwant %x", out, want)
	}
}

func TestShareEnumGolden(t *testing.T) {
	t.Parallel()
	var st rpcState
	h := tHandler(t, Options{ShareList: []ShareInfo{
		{Name: "Data", Type: STypeDiskTree},
		{Name: "IPC$", Type: STypeIPC | STypeSpecial, Remark: "IPC Service"},
	}})
	st.handle(h, tSrvsvcBind(t, 1, 4280))
	out := st.handle(h, tRequest(2, 3, 0, 15, tEnumStub(`\\h`, 1, true)))
	want := []byte{
		// 0: response, first and last fragment, frag_length 188, call_id 2.
		0x05, 0x00, 0x02, 0x03, 0x10, 0x00, 0x00, 0x00,
		0xbc, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
		// 16: alloc_hint 164 (the stub), p_cont_id 0, cancel_count 0.
		0xa4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		// Stub offset 0: Level 1, union tag 1, pointer to the container.
		0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
		// 12: the deferred container: EntriesRead 2, pointer to Buffer.
		0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00,
		// 20: the conformant array: maximum count 2, then two SHARE_INFO_1
		// {netname pointer, type, remark pointer}.
		0x02, 0x00, 0x00, 0x00,
		0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
		0x10, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x80, 0x14, 0x00, 0x02, 0x00,
		// 48: "Data": maximum 5, offset 0, actual 5, characters, NUL and
		// two bytes of padding to 72.
		0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
		'D', 0, 'a', 0, 't', 0, 'a', 0, 0, 0, 0, 0,
		// 72: "": 1, 0, 1, NUL, padding to 88.
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0,
		// 88: "IPC$", padding to 112.
		0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
		'I', 0, 'P', 0, 'C', 0, '$', 0, 0, 0, 0, 0,
		// 112: "IPC Service": 12 elements, ends at 148.
		0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00,
		'I', 0, 'P', 0, 'C', 0, ' ', 0, 'S', 0, 'e', 0, 'r', 0, 'v', 0, 'i', 0, 'c', 0, 'e', 0, 0, 0,
		// 148: TotalEntries 2, ResumeHandle pointer and value 0, return
		// value NERR_Success.
		0x02, 0x00, 0x00, 0x00, 0x18, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	if len(out) != 1 || !bytes.Equal(out[0], want) {
		t.Fatalf("response\n got %x\nwant %x", out, want)
	}
}

// tAuthBind is a bind whose auth_length is 8.
func tAuthBind(t *testing.T) []byte {
	b := tSrvsvcBind(t, 1, 4280)
	le16.PutUint16(b[10:], 8)
	return b
}

func TestRPCProtocol(t *testing.T) {
	t.Parallel()
	enum := tEnumStub("", 1, false)
	bigEndian := func(p []byte) []byte {
		p = bytes.Clone(p)
		p[4] = 0x00
		p[8], p[9] = p[9], p[8]
		return p
	}
	withFlags := func(p []byte, flags byte) []byte {
		p = bytes.Clone(p)
		p[3] = flags
		return p
	}
	withByte := func(p []byte, i int, v byte) []byte {
		p = bytes.Clone(p)
		p[i] = v
		return p
	}
	objectReq := func() []byte {
		b := tHeader(0, 3|0x80, 2)
		b = le16.AppendUint32(b, 0)
		b = le16.AppendUint16(b, 0)
		b = le16.AppendUint16(b, 15)
		b = append(b, make([]byte, 16)...) // object UUID
		return tFinish(append(b, enum...))
	}
	alter := func(id uint16, iface string) []byte {
		return tBind(14, 3, 0, 0, tCtx{id: id, abstract: tSyntax(t, iface, 3, 0), transfers: [][]byte{tSyntax(t, tNDRUUID, 2, 0)}})
	}
	level1Entries := func() []byte {
		// A level 1 container with one entry {"x", 0, ""} on input.
		var b []byte
		put := func(v uint32) {
			for len(b)%4 != 0 {
				b = append(b, 0)
			}
			b = le16.AppendUint32(b, v)
		}
		put(0) // ServerName
		put(1)
		put(1)
		put(2)
		put(1) // EntriesRead
		put(3) // Buffer
		put(1) // maximum count
		put(4)
		put(0)
		put(5)
		for _, s := range []string{"x", ""} {
			n := u32(len(s) + 1)
			put(n)
			put(0)
			put(n)
			b = append(b, u16le(s)...)
			b = append(b, 0, 0)
		}
		put(0xFFFFFFFF)
		put(0)
		return b
	}
	bind := tSrvsvcBind(t, 1, 4280)
	// Fragments of one call whose stub data passes 1 MiB.
	huge := [][]byte{bind, tRequest(2, 1, 0, 15, make([]byte, 65000))}
	for range 16 {
		huge = append(huge, tRequest(2, 0, 0, 15, make([]byte, 65000)))
	}
	tests := []struct {
		name string
		pdus [][]byte // sent in order; the outputs of the last are checked
		want byte     // PTYPE of the single answer, or 0 for none
		code uint32   // fault status or bind_nak reason
	}{
		{name: "request before bind", pdus: [][]byte{tRequest(2, 3, 0, 15, enum)}, want: 3, code: ncaProtoError},
		{name: "big-endian bind", pdus: [][]byte{bigEndian(bind)}, want: 13, code: 4},
		{name: "version 4 bind", pdus: [][]byte{withByte(bind, 0, 4)}, want: 13, code: 4},
		{name: "minor version 2 bind", pdus: [][]byte{withByte(bind, 1, 2)}, want: 13, code: 4},
		{name: "EBCDIC bind", pdus: [][]byte{withByte(bind, 4, 0x11)}, want: 13, code: 4},
		{name: "second bind", pdus: [][]byte{bind, bind}, want: 13, code: 4},
		{name: "bind with auth", pdus: [][]byte{tAuthBind(t)}, want: 13, code: 8},
		{name: "bind not first and last", pdus: [][]byte{withFlags(bind, 1)}, want: 13, code: 4},
		{name: "bind context list truncated", pdus: [][]byte{tFinish(bind[:40])}, want: 13, code: 4},
		{name: "bind transfer syntaxes truncated", pdus: [][]byte{tFinish(bind[:60])}, want: 13, code: 4},
		{name: "bind header truncated", pdus: [][]byte{tFinish(bind[:20])}, want: 13, code: 4},
		{name: "alter_context before bind", pdus: [][]byte{alter(1, tSrvsvcUUID)}, want: 3, code: ncaProtoError},
		{name: "alter_context with auth", pdus: [][]byte{bind, func() []byte {
			b := alter(1, tSrvsvcUUID)
			le16.PutUint16(b[10:], 8)
			return b
		}()}, want: 3, code: ncaUnsupportedAuthnLvl},
		{name: "alter_context truncated", pdus: [][]byte{bind, tFinish(alter(1, tSrvsvcUUID)[:30])}, want: 3, code: ncaProtoError},
		{name: "alter_context adds a context", pdus: [][]byte{bind, alter(1, tSrvsvcUUID), tRequest(2, 3, 1, 15, enum)}, want: 2},
		{name: "alter_context with another interface", pdus: [][]byte{bind, alter(1, tLsarpcUUID), tRequest(2, 3, 1, 15, enum)}, want: 3, code: ncaUnkIf},
		{name: "unknown context", pdus: [][]byte{bind, tRequest(2, 3, 9, 15, enum)}, want: 3, code: ncaInvalidPresContext},
		{name: "request with auth", pdus: [][]byte{bind, func() []byte {
			b := tRequest(2, 3, 0, 15, enum)
			le16.PutUint16(b[10:], 8)
			return b
		}()}, want: 3, code: ncaUnsupportedAuthnLvl},
		{name: "big-endian request", pdus: [][]byte{bind, bigEndian(tRequest(2, 3, 0, 15, enum))}, want: 3, code: ncaProtoError},
		{name: "request header truncated", pdus: [][]byte{bind, tFinish(tRequest(2, 3, 0, 15, enum)[:20])}, want: 3, code: ncaProtoError},
		{name: "object UUID missing", pdus: [][]byte{bind, withFlags(tFinish(tRequest(2, 3, 0, 15, nil)), 0x83)}, want: 3, code: ncaProtoError},
		{name: "object UUID", pdus: [][]byte{bind, objectReq()}, want: 2},
		{name: "two fragments", pdus: [][]byte{bind, tRequest(2, 1, 0, 15, enum[:8]), tRequest(2, 2, 0, 15, enum[8:])}, want: 2},
		{name: "first fragment", pdus: [][]byte{bind, tRequest(2, 1, 0, 15, enum[:8])}},
		{name: "fragment of another call", pdus: [][]byte{bind, tRequest(2, 1, 0, 15, enum[:8]), tRequest(3, 2, 0, 15, enum[8:])}, want: 3, code: ncaProtoError},
		{name: "middle fragment without a call", pdus: [][]byte{bind, tRequest(2, 0, 0, 15, enum)}, want: 3, code: ncaProtoError},
		{name: "first fragment twice", pdus: [][]byte{bind, tRequest(2, 1, 0, 15, enum[:8]), tRequest(2, 1, 0, 15, enum)}, want: 3, code: ncaProtoError},
		{name: "orphaned call", pdus: [][]byte{bind, tRequest(2, 1, 0, 15, enum[:8]), tFinish(tHeader(19, 3, 2)), tRequest(2, 2, 0, 15, enum[8:])}, want: 3, code: ncaProtoError},
		{name: "orphaned without a call", pdus: [][]byte{bind, tFinish(tHeader(19, 3, 2))}},
		{name: "co_cancel", pdus: [][]byte{bind, tFinish(tHeader(18, 3, 2))}},
		{name: "shutdown from the client", pdus: [][]byte{bind, tFinish(tHeader(17, 3, 2))}, want: 3, code: ncaProtoError},
		{name: "unknown opnum", pdus: [][]byte{bind, tRequest(2, 3, 0, 16, enum)}, want: 3, code: ncaOpRngError},
		{name: "empty stub", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, nil)}, want: 3, code: rpcBadStubData},
		{name: "truncated stub", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, enum[:len(enum)-4])}, want: 3, code: rpcBadStubData},
		{name: "union tag mismatch", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, withByte(enum, 8, 2))}, want: 3, code: rpcBadStubData},
		{name: "server name", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, tEnumStub(`\\server`, 1, true))}, want: 2},
		{name: "server name counts", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, withByte(tEnumStub(`\\s`, 1, false), 4, 1))}, want: 3, code: rpcBadStubData},
		{name: "server name overruns", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, withByte(withByte(tEnumStub(`\\s`, 1, false), 4, 0x40), 12, 0x40))}, want: 3, code: rpcBadStubData},
		{name: "level 1 entries on input", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, level1Entries())}, want: 2},
		{name: "level 1 entries miscounted", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, withByte(level1Entries(), 24, 2))}, want: 3, code: rpcBadStubData},
		{name: "level 2 entries on input", pdus: [][]byte{bind, tRequest(2, 3, 0, 15, withByte(withByte(level1Entries(), 4, 2), 8, 2))}, want: 3, code: rpcBadStubData},
		{name: "call over 1 MiB", pdus: huge, want: 3, code: ncaProtoError},
		{name: "unsupported response type", pdus: [][]byte{bind, tFinish(tHeader(2, 3, 2))}, want: 3, code: ncaProtoError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var st rpcState
			h := tHandler(t, Options{Shares: nil})
			var out [][]byte
			for _, p := range tc.pdus {
				out = st.handle(h, p)
			}
			if tc.want == 0 {
				if len(out) != 0 {
					t.Fatalf("answers %x, want none", out)
				}
				return
			}
			if len(out) != 1 {
				t.Fatalf("%d answers, want 1", len(out))
			}
			p := tDecodePDU(t, out[0])
			if p.ptype != tc.want {
				t.Fatalf("PTYPE %d, want %d: %x", p.ptype, tc.want, out[0])
			}
			switch p.ptype {
			case 3:
				if p.status != tc.code {
					t.Errorf("fault status %#x, want %#x", p.status, tc.code)
				}
				if p.flags != 0x23 {
					t.Errorf("fault flags %#x, want FIRST|LAST|DID_NOT_EXECUTE", p.flags)
				}
			case 13:
				if p.reason != uint16(tc.code) { //nolint:gosec // small reasons
					t.Errorf("bind_nak reason %d, want %d", p.reason, tc.code)
				}
			case 2:
				if e := tDecodeEnum(t, p.stub); e.status != 0 || e.level != 1 {
					t.Errorf("response status %#x level %d", e.status, e.level)
				}
			}
		})
	}
}

func TestBindNegotiation(t *testing.T) {
	t.Parallel()
	srvsvc := func(t *testing.T, major, minor uint16, transfers ...[]byte) tCtx {
		return tCtx{abstract: tSyntax(t, tSrvsvcUUID, major, minor), transfers: transfers}
	}
	tests := []struct {
		name             string
		maxXmit, maxRecv uint16
		rpcMaxFrag       uint16
		ctx              func(t *testing.T) tCtx
		wantXmit         uint16
		wantRecv         uint16
		wantResult       [2]uint16
	}{
		{name: "srvsvc NDR", maxXmit: 4280, maxRecv: 4280, wantXmit: 4280, wantRecv: 4280,
			ctx: func(t *testing.T) tCtx { return srvsvc(t, 3, 0, tSyntax(t, tNDRUUID, 2, 0)) }},
		{name: "NDR after NDR64", maxXmit: 5000, maxRecv: 5000, wantXmit: 4280, wantRecv: 4280,
			ctx: func(t *testing.T) tCtx {
				return srvsvc(t, 3, 0, tSyntax(t, tNDR64UUID, 1, 0), tSyntax(t, tNDRUUID, 2, 0))
			}},
		{name: "no negotiation", wantXmit: 1432, wantRecv: 1432,
			ctx: func(t *testing.T) tCtx { return srvsvc(t, 3, 0, tSyntax(t, tNDRUUID, 2, 0)) }},
		{name: "RPCMaxFrag", maxXmit: 4280, maxRecv: 4280, rpcMaxFrag: 100, wantXmit: 100, wantRecv: 4280,
			ctx: func(t *testing.T) tCtx { return srvsvc(t, 3, 0, tSyntax(t, tNDRUUID, 2, 0)) }},
		{name: "client receives less", maxXmit: 2000, maxRecv: 3000, rpcMaxFrag: 4000, wantXmit: 3000, wantRecv: 2000,
			ctx: func(t *testing.T) tCtx { return srvsvc(t, 3, 0, tSyntax(t, tNDRUUID, 2, 0)) }},
		{name: "NDR version 1", maxXmit: 4280, maxRecv: 4280, wantXmit: 4280, wantRecv: 4280, wantResult: [2]uint16{2, 2},
			ctx: func(t *testing.T) tCtx { return srvsvc(t, 3, 0, tSyntax(t, tNDRUUID, 1, 0)) }},
		{name: "no transfer syntax", maxXmit: 4280, maxRecv: 4280, wantXmit: 4280, wantRecv: 4280, wantResult: [2]uint16{2, 2},
			ctx: func(t *testing.T) tCtx { return srvsvc(t, 3, 0) }},
		{name: "srvsvc 2.0", maxXmit: 4280, maxRecv: 4280, wantXmit: 4280, wantRecv: 4280, wantResult: [2]uint16{2, 1},
			ctx: func(t *testing.T) tCtx { return srvsvc(t, 2, 0, tSyntax(t, tNDRUUID, 2, 0)) }},
		{name: "srvsvc 3.1", maxXmit: 4280, maxRecv: 4280, wantXmit: 4280, wantRecv: 4280, wantResult: [2]uint16{2, 1},
			ctx: func(t *testing.T) tCtx { return srvsvc(t, 3, 1, tSyntax(t, tNDRUUID, 2, 0)) }},
		{name: "lsarpc", maxXmit: 4280, maxRecv: 4280, wantXmit: 4280, wantRecv: 4280, wantResult: [2]uint16{2, 1},
			ctx: func(t *testing.T) tCtx {
				return tCtx{abstract: tSyntax(t, tLsarpcUUID, 0, 0), transfers: [][]byte{tSyntax(t, tNDRUUID, 2, 0)}}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var st rpcState
			h := tHandler(t, Options{RPCMaxFrag: tc.rpcMaxFrag})
			out := st.handle(h, tBind(11, 7, tc.maxXmit, tc.maxRecv, tc.ctx(t)))
			if len(out) != 1 {
				t.Fatalf("%d answers", len(out))
			}
			p := tDecodePDU(t, out[0])
			if p.ptype != 12 || p.callID != 7 || p.flags != 3 {
				t.Fatalf("PTYPE %d call %d flags %#x, want a bind_ack to call 7", p.ptype, p.callID, p.flags)
			}
			if p.maxXmit != tc.wantXmit || p.maxRecv != tc.wantRecv {
				t.Errorf("max_xmit_frag %d max_recv_frag %d, want %d and %d", p.maxXmit, p.maxRecv, tc.wantXmit, tc.wantRecv)
			}
			if p.group != 0x1234 || p.secAddr != `\PIPE\srvsvc` {
				t.Errorf("assoc_group_id %#x sec_addr %q", p.group, p.secAddr)
			}
			if len(p.results) != 1 || p.results[0] != tc.wantResult {
				t.Fatalf("results %v, want %v", p.results, tc.wantResult)
			}
			wantSyn := make([]byte, 20)
			if tc.wantResult[0] == 0 {
				wantSyn = tSyntax(t, tNDRUUID, 2, 0)
			}
			if !bytes.Equal(p.resultSyns[0], wantSyn) {
				t.Errorf("transfer syntax %x, want %x", p.resultSyns[0], wantSyn)
			}
		})
	}
}

func TestAlterContextResponse(t *testing.T) {
	t.Parallel()
	var st rpcState
	h := tHandler(t, Options{})
	st.handle(h, tSrvsvcBind(t, 1, 4280))
	out := st.handle(h, tBind(14, 2, 0, 0,
		tCtx{id: 5, abstract: tSyntax(t, tLsarpcUUID, 0, 0), transfers: [][]byte{tSyntax(t, tNDRUUID, 2, 0)}},
		tCtx{id: 6, abstract: tSyntax(t, tSrvsvcUUID, 3, 0), transfers: [][]byte{tSyntax(t, tNDRUUID, 2, 0)}},
	))
	if len(out) != 1 {
		t.Fatalf("%d answers", len(out))
	}
	p := tDecodePDU(t, out[0])
	if p.ptype != 15 || p.secAddr != "" || p.maxXmit != 4280 || p.group != 0x1234 {
		t.Fatalf("alter_context_resp %+v", p)
	}
	if want := [][2]uint16{{2, 1}, {0, 0}}; !slices.Equal(p.results, want) {
		t.Errorf("results %v, want %v", p.results, want)
	}
	// Context 0 of the bind still works, and so does 6.
	for _, id := range []uint16{0, 6} {
		if r := tDecodePDU(t, st.handle(h, tRequest(3, 3, id, 15, tEnumStub("", 1, false)))[0]); r.ptype != 2 || r.ctxID != id {
			t.Errorf("request on context %d: PTYPE %d context %d", id, r.ptype, r.ctxID)
		}
	}
}

func TestResponseFragments(t *testing.T) {
	t.Parallel()
	many := make([]ShareInfo, 200)
	for i := range many {
		many[i] = ShareInfo{Name: strings.Repeat("s", i%40) + "x", Type: uint32(i % 4), Remark: strings.Repeat("r", i%7)} //nolint:gosec // small
	}
	tests := []struct {
		name    string
		maxFrag uint16
		maxRecv uint16
		shares  []ShareInfo
		frags   int // 0: more than one
	}{
		{name: "one fragment", maxRecv: 4280, shares: many[:3], frags: 1},
		{name: "negotiated size", maxRecv: 4280, shares: many},
		{name: "minimum size", maxRecv: 4280, maxFrag: 32, shares: many[:2]},
		{name: "odd size", maxRecv: 1500, maxFrag: 77, shares: many[:9]},
		{name: "no shares", maxRecv: 4280, maxFrag: 32, shares: []ShareInfo{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var st rpcState
			h := tHandler(t, Options{RPCMaxFrag: tc.maxFrag, ShareList: tc.shares})
			ack := tDecodePDU(t, st.handle(h, tSrvsvcBind(t, 1, tc.maxRecv))[0])
			out := st.handle(h, tRequest(2, 3, 0, 15, tEnumStub("", 1, false)))
			if tc.frags != 0 && len(out) != tc.frags {
				t.Errorf("%d fragments, want %d", len(out), tc.frags)
			}
			if tc.frags == 0 && len(out) < 2 {
				t.Errorf("%d fragments, want several", len(out))
			}
			e := tDecodeEnum(t, tReassemble(t, out, 2, int(ack.maxXmit)))
			if e.status != 0 || int(e.total) != len(tc.shares) || !slices.Equal(e.shares, tc.shares) {
				t.Errorf("decoded %d shares, total %d, status %#x; want %d", len(e.shares), e.total, e.status, len(tc.shares))
			}
			if e.resume {
				t.Error("ResumeHandle not null, request's was")
			}
		})
	}
}

func TestShareEnumLevels(t *testing.T) {
	t.Parallel()
	for _, level := range []uint32{0, 2, 501, 502, 503, 7} {
		var st rpcState
		h := tHandler(t, Options{})
		st.handle(h, tSrvsvcBind(t, 1, 4280))
		out := st.handle(h, tRequest(2, 3, 0, 15, tEnumStub("", level, true)))
		e := tDecodeEnum(t, tReassemble(t, out, 2, 4280))
		if e.level != level || e.container || e.total != 0 || !e.resume || e.resumeVal != 0 || e.status != 0x7C {
			t.Errorf("level %d: %+v, want ERROR_INVALID_LEVEL with a null arm", level, e)
		}
	}
}

func TestOptionsShareList(t *testing.T) {
	t.Parallel()
	o := Options{Shares: map[string]fs.FS{"zeta": nil, "Alpha": nil, "beta": nil}}
	got := o.shareList()
	want := []ShareInfo{
		{Name: "Alpha"}, {Name: "beta"}, {Name: "zeta"},
		{Name: "IPC$", Type: 0x80000003, Remark: "IPC Service"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("shareList() = %v, want %v", got, want)
	}
	if got := (&Options{ShareList: []ShareInfo{}}).shareList(); len(got) != 0 {
		t.Errorf("empty ShareList gives %v", got)
	}
	for _, bad := range []Options{
		{Shares: map[string]fs.FS{"ipc$": nil}},
		{RPCMaxFrag: 31},
	} {
		if _, err := bad.resolved(); err == nil {
			t.Errorf("resolved(%+v) accepted", bad)
		}
	}
	if _, err := (Options{RPCMaxFrag: 32}).resolved(); err != nil {
		t.Errorf("RPCMaxFrag 32: %v", err)
	}
}
