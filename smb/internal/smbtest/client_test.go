package smbtest

import (
	"bytes"
	"encoding/binary"
	"io/fs"
	"net"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf16"
)

// This file is a minimal SMB2 client for the tests, written from the
// [MS-SMB2], [MS-SPNG] and [MS-NLMP] layouts independently of the server
// code.

var le16 = binary.LittleEndian

// u32 converts a small test length.
func u32(n int) uint32 {
	return uint32(n) //nolint:gosec // test data is small
}

// u16le encodes s as UTF-16LE.
func u16le(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		b = le16.AppendUint16(b, c)
	}
	return b
}

// tlv encodes a DER element.
func tlv(tag byte, parts ...[]byte) []byte {
	c := bytes.Join(parts, nil)
	n := u16(len(c))
	switch {
	case n < 128:
		return append([]byte{tag, byte(n)}, c...)
	case n < 256:
		return append([]byte{tag, 0x81, byte(n)}, c...)
	default:
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n & 0xff)}, c...)
	}
}

// readTLV decodes one DER element with a length of up to two octets.
func readTLV(t *testing.T, b []byte) (tag byte, content, rest []byte) {
	t.Helper()
	if len(b) < 2 {
		t.Fatalf("DER element truncated: %x", b)
	}
	n, p := int(b[1]), 2
	switch n {
	case 0x81:
		n, p = int(b[2]), 3
	case 0x82:
		n, p = int(b[2])<<8|int(b[3]), 4
	}
	if p+n > len(b) {
		t.Fatalf("DER length %d overruns %d bytes", n, len(b)-p)
	}
	return b[0], b[p : p+n], b[p+n:]
}

var (
	spnegoOID = []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	ntlmOID   = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	krbOID    = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}
)

// initToken builds a GSS InitialContextToken with a NegTokenInit (RFC 4178
// 4.2.1). mechToken is left out when nil.
func initToken(mechs [][]byte, mechToken []byte) []byte {
	var oids [][]byte
	for _, m := range mechs {
		oids = append(oids, tlv(0x06, m))
	}
	fields := [][]byte{tlv(0xa0, tlv(0x30, oids...))}
	if mechToken != nil {
		fields = append(fields, tlv(0xa2, tlv(0x04, mechToken)))
	}
	return tlv(0x60, tlv(0x06, spnegoOID), tlv(0xa0, tlv(0x30, fields...)))
}

// respToken builds a NegTokenResp (RFC 4178 4.2.2) carrying tok.
func respToken(tok []byte) []byte {
	return tlv(0xa1, tlv(0x30, tlv(0xa2, tlv(0x04, tok))))
}

// ntlmNegotiate builds an NTLM NEGOTIATE_MESSAGE ([MS-NLMP] 2.2.1.1) with
// UNICODE, REQUEST_TARGET, NTLM, ALWAYS_SIGN and EXTENDED_SESSIONSECURITY.
func ntlmNegotiate(extra uint32) []byte {
	m := make([]byte, 32)
	copy(m, "NTLMSSP\x00")
	le16.PutUint32(m[8:], 1)
	le16.PutUint32(m[12:], 0x00000001|0x00000004|0x00000200|0x00008000|0x00080000|extra)
	return m
}

// ntlmAuthenticate builds an AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3) with
// the given responses and user name.
func ntlmAuthenticate(lm, nt []byte, user string) []byte {
	m := make([]byte, 88)
	copy(m, "NTLMSSP\x00")
	le16.PutUint32(m[8:], 3)
	field := func(off int, data []byte) {
		le16.PutUint16(m[off:], u16(len(data)))
		le16.PutUint16(m[off+2:], u16(len(data)))
		le16.PutUint32(m[off+4:], u32(len(m)))
		m = append(m, data...)
	}
	field(12, lm)
	field(20, nt)
	field(28, nil)
	field(36, u16le(user))
	field(44, nil)
	field(52, nil)
	le16.PutUint32(m[60:], 0x00000001|0x00000800|0x00008000)
	return m
}

// resp is a decoded response message.
type resp struct {
	raw       []byte
	status    uint32
	command   uint16
	credits   uint16
	flags     uint32
	next      uint32
	messageID uint64
	treeID    uint32
	sessionID uint64
	body      []byte
}

func decodeResp(t *testing.T, m []byte) resp {
	t.Helper()
	if len(m) < 64 || !bytes.Equal(m[:4], []byte("\xfeSMB")) {
		t.Fatalf("response %x is not an SMB2 message", m)
	}
	return resp{
		raw:       m,
		status:    le16.Uint32(m[8:]),
		command:   le16.Uint16(m[12:]),
		credits:   le16.Uint16(m[14:]),
		flags:     le16.Uint32(m[16:]),
		next:      le16.Uint32(m[20:]),
		messageID: le16.Uint64(m[24:]),
		treeID:    le16.Uint32(m[36:]),
		sessionID: le16.Uint64(m[40:]),
		body:      m[64:],
	}
}

// errData returns the ErrorData of an ERROR response (2.2.2), checking its
// fixed fields.
func (r resp) errData(t *testing.T) (contexts int, data []byte) {
	t.Helper()
	if len(r.body) < 9 || le16.Uint16(r.body) != 9 {
		t.Fatalf("ERROR body %x: want StructureSize 9 and at least 9 bytes", r.body)
	}
	n := int(le16.Uint32(r.body[4:]))
	if 8+n > len(r.body) {
		t.Fatalf("ERROR ByteCount %d overruns %d-byte body", n, len(r.body))
	}
	return int(r.body[2]), r.body[8 : 8+n]
}

// client is a test connection.
type client struct {
	t       *testing.T
	c       net.Conn
	mid     uint64
	dialect uint16
	sid     uint64
	tid     uint32
	charge  uint16 // CreditCharge for the next requests

	// signKey, when set, signs every request built by msg with the
	// algorithm signAlg (see tSign).
	signKey []byte
	signAlg uint16

	// crypt, when set, decrypts encrypted responses and, if crypt.on,
	// encrypts every request sent by do and compound (see tCrypt).
	// lastEncrypted reports whether the last response arrived encrypted.
	crypt         *tCrypt
	lastEncrypted bool

	// verify, when set, is called with every response do returns.
	verify func(r resp)
}

func dialClient(t *testing.T, s *Server, dialect uint16) *client {
	t.Helper()
	k := &client{t: t, c: mustDial(t, s), dialect: dialect}
	r := parseResp(t, roundTrip(t, k.c, negReq{dialects: []uint16{dialect}, contexts: []testContext{preauthCtx(1)}}.build()))
	if r.status != 0 || r.dialect != dialect {
		t.Fatalf("negotiate %#x = status %#x dialect %#x", dialect, r.status, r.dialect)
	}
	k.mid = 1
	return k
}

// msg builds a request with the next MessageId and the client's IDs.
func (k *client) msg(cmd uint16, body []byte) []byte {
	h := hdr(cmd, 0, k.mid)
	k.mid++
	if k.charge > 1 {
		k.mid += uint64(k.charge) - 1
	}
	le16.PutUint16(h[6:], k.charge)
	le16.PutUint32(h[36:], k.tid)
	le16.PutUint64(h[40:], k.sid)
	h = append(h, body...)
	if k.signKey != nil {
		tSignMsg(k.signAlg, k.signKey, h)
	}
	return h
}

func (k *client) do(cmd uint16, body []byte) resp {
	k.t.Helper()
	r := decodeResp(k.t, k.exchange(k.msg(cmd, body)))
	if k.verify != nil {
		k.verify(r)
	}
	return r
}

// exchange sends one frame, encrypted if k.crypt.on, and returns the
// response, decrypted if it came in a TRANSFORM_HEADER.
func (k *client) exchange(m []byte) []byte {
	k.t.Helper()
	if k.crypt != nil && k.crypt.on {
		m = k.crypt.seal(m)
	}
	raw := roundTrip(k.t, k.c, m)
	k.lastEncrypted = len(raw) > 0 && raw[0] == 0xFD
	if !k.lastEncrypted {
		return raw
	}
	if k.crypt == nil {
		k.t.Fatalf("encrypted response %x without session keys", raw[:52])
	}
	plain, err := k.crypt.open(raw)
	if err != nil {
		k.t.Fatalf("decrypting response: %v", err)
	}
	return plain
}

// frame sends several messages as one compound frame and returns the
// responses split by NextCommand.
func (k *client) compound(msgs ...[]byte) []resp {
	k.t.Helper()
	var f []byte
	for i, m := range msgs {
		if i < len(msgs)-1 {
			for len(m)%8 != 0 {
				m = append(m, 0)
			}
			le16.PutUint32(m[20:], u32(len(m)))
		}
		f = append(f, m...)
	}
	raw := k.exchange(f)
	var out []resp
	for {
		r := decodeResp(k.t, raw)
		if r.next == 0 {
			out = append(out, r)
			return out
		}
		if r.next%8 != 0 || int(r.next) > len(raw) {
			k.t.Fatalf("response NextCommand %d: want 8-aligned and inside %d bytes", r.next, len(raw))
		}
		r.raw, r.body = raw[:r.next], raw[64:r.next]
		out = append(out, r)
		raw = raw[r.next:]
	}
}

func sessionSetupBody(token []byte) []byte {
	b := make([]byte, 24)
	le16.PutUint16(b[0:], 25)
	le16.PutUint16(b[12:], 64+24)
	le16.PutUint16(b[14:], u16(len(token)))
	return append(b, token...)
}

// login runs an anonymous NTLM logon through SPNEGO.
func (k *client) login() {
	k.t.Helper()
	r := k.do(CommandSessionSetup, sessionSetupBody(initToken([][]byte{ntlmOID}, ntlmNegotiate(0))))
	if r.status != StatusMoreProcessingRequired || r.sessionID == 0 {
		k.t.Fatalf("first SESSION_SETUP = status %#x session %#x", r.status, r.sessionID)
	}
	k.sid = r.sessionID
	r = k.do(CommandSessionSetup, sessionSetupBody(respToken(ntlmAuthenticate([]byte{0}, nil, ""))))
	if r.status != 0 {
		k.t.Fatalf("second SESSION_SETUP = status %#x", r.status)
	}
}

func treeConnectBody(path string) []byte {
	p := u16le(path)
	b := make([]byte, 8)
	le16.PutUint16(b[0:], 9)
	le16.PutUint16(b[4:], 64+8)
	le16.PutUint16(b[6:], u16(len(p)))
	return append(b, p...)
}

func (k *client) connect(share string) {
	k.t.Helper()
	r := k.do(CommandTreeConnect, treeConnectBody(`\\127.0.0.1\`+share))
	if r.status != 0 || r.treeID == 0 {
		k.t.Fatalf("TREE_CONNECT %s = status %#x tree %#x", share, r.status, r.treeID)
	}
	k.tid = r.treeID
}

// createReq holds the CREATE request fields a test varies.
type createReq struct {
	name        string
	access      uint32
	disposition uint32
	options     uint32
	oplock      byte
	contexts    []byte // a create context list, placed 8-aligned after the name
	rawName     []byte // overrides name
}

const (
	genRead     = 0x80000000
	readAttrs   = 0x00000080
	dirOpt      = 0x00000001
	nonDirOpt   = 0x00000040
	reparseOpt  = 0x00200000
	dispOpen    = 1
	attrDir     = 0x10
	attrArch    = 0x20
	attrReparse = 0x400
	tagSymlink  = 0xA000000C
)

func (c createReq) body() []byte {
	name := u16le(c.name)
	if c.rawName != nil {
		name = c.rawName
	}
	b := make([]byte, 56)
	le16.PutUint16(b[0:], 57)
	b[3] = c.oplock
	le16.PutUint32(b[4:], 2) // Impersonation
	le16.PutUint32(b[24:], c.access)
	le16.PutUint32(b[32:], 7) // share read, write, delete
	le16.PutUint32(b[36:], c.disposition)
	le16.PutUint32(b[40:], c.options)
	le16.PutUint16(b[44:], 64+56)
	le16.PutUint16(b[46:], u16(len(name)))
	b = append(b, name...)
	if len(name) == 0 {
		b = append(b, 0) // Buffer is at least one byte (2.2.13)
	}
	if c.contexts != nil {
		for (64+len(b))%8 != 0 {
			b = append(b, 0)
		}
		le16.PutUint32(b[48:], u32(64+len(b)))
		le16.PutUint32(b[52:], u32(len(c.contexts)))
		b = append(b, c.contexts...)
	}
	return b
}

// open sends CREATE and returns the response and the FileId.
func (k *client) open(c createReq) (resp, [16]byte) {
	k.t.Helper()
	r := k.do(CommandCreate, c.body())
	var fid [16]byte
	if r.status == 0 {
		if len(r.body) < 88 || le16.Uint16(r.body) != 89 {
			k.t.Fatalf("CREATE response body %x", r.body)
		}
		copy(fid[:], r.body[64:80])
	}
	return r, fid
}

// mustOpen opens name for GENERIC_READ.
func (k *client) mustOpen(name string, options uint32) [16]byte {
	k.t.Helper()
	r, fid := k.open(createReq{name: name, access: genRead, disposition: dispOpen, options: options})
	if r.status != 0 {
		k.t.Fatalf("CREATE %q = status %#x", name, r.status)
	}
	return fid
}

func closeBody(fid [16]byte, flags uint16) []byte {
	b := make([]byte, 24)
	le16.PutUint16(b[0:], 24)
	le16.PutUint16(b[2:], flags)
	copy(b[8:], fid[:])
	return b
}

func readBody(fid [16]byte, off uint64, n, minCount uint32) []byte {
	b := make([]byte, 49)
	le16.PutUint16(b[0:], 49)
	le16.PutUint32(b[4:], n)
	le16.PutUint64(b[8:], off)
	copy(b[16:], fid[:])
	le16.PutUint32(b[32:], minCount)
	return b
}

func ioctlBody(ctl uint32, fid [16]byte, maxOut, flags uint32) []byte {
	b := make([]byte, 56)
	le16.PutUint16(b[0:], 57)
	le16.PutUint32(b[4:], ctl)
	copy(b[8:], fid[:])
	le16.PutUint32(b[24:], 64+56)
	le16.PutUint32(b[44:], maxOut)
	le16.PutUint32(b[48:], flags)
	return b
}

func queryDirBody(class, flags byte, fid [16]byte, pattern string, outLen uint32) []byte {
	p := u16le(pattern)
	b := make([]byte, 32)
	le16.PutUint16(b[0:], 33)
	b[2], b[3] = class, flags
	copy(b[8:], fid[:])
	if len(p) > 0 {
		le16.PutUint16(b[24:], 64+32)
		le16.PutUint16(b[26:], u16(len(p)))
	}
	le16.PutUint32(b[28:], outLen)
	b = append(b, p...)
	if len(p) == 0 {
		b = append(b, 0)
	}
	return b
}

func queryInfoBody(infoType, class byte, fid [16]byte, outLen uint32) []byte {
	b := make([]byte, 41)
	le16.PutUint16(b[0:], 41)
	b[2], b[3] = infoType, class
	le16.PutUint32(b[4:], outLen)
	copy(b[24:], fid[:])
	return b
}

var allFF = [16]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
}

var testTime = time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)

// testShare is the share most tests use.
func testShare() fstest.MapFS {
	big := make([]byte, 70000)
	for i := range big {
		big[i] = byte(i % 251)
	}
	return fstest.MapFS{
		"dir/file.txt": {Data: []byte("hello"), ModTime: testTime},
		"dir/sub":      {Mode: fs.ModeDir | 0o755, ModTime: testTime},
		"dir/flink":    {Mode: fs.ModeSymlink, Data: []byte("file.txt")},
		"link":         {Mode: fs.ModeSymlink, Data: []byte("dir")},
		"abs":          {Mode: fs.ModeSymlink, Data: []byte("/dir/sub")},
		"up":           {Mode: fs.ModeSymlink, Data: []byte("../outside/x")},
		"big.bin":      {Data: big, ModTime: testTime},
		"list/a":       {Data: []byte("a")},
		"list/b":       {Data: []byte("bb")},
		"list/c":       {Data: []byte("ccc")},
		"list/d":       {Data: []byte("dddd")},
		"list/e":       {Data: []byte("eeeee")},
	}
}

// openSession dials, negotiates dialect, logs on anonymously and connects to
// the share "Data".
func openSession(t *testing.T, opts Options, dialect uint16) (*Server, *client) {
	t.Helper()
	if opts.Shares == nil {
		opts.Shares = map[string]fs.FS{"Data": testShare()}
	}
	if opts.Credits == 0 {
		opts.Credits = 16
	}
	s := mustServer(t, opts)
	k := dialClient(t, s, dialect)
	k.login()
	k.connect("data")
	return s, k
}
