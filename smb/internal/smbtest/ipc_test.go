package smbtest

import (
	"bytes"
	"io/fs"
	"slices"
	"testing"
)

// Share enumeration over a real connection: IPC$, the srvsvc pipe and
// DCE/RPC through FSCTL_PIPE_TRANSCEIVE, READ and WRITE.

const (
	tTransceive = 0x0011C017 // FSCTL_PIPE_TRANSCEIVE
	tPipeAccess = 0x0012019F // read/write data, append, EAs, attributes, READ_CONTROL, SYNCHRONIZE
)

// connectIPC connects k to IPC$ and checks the TREE_CONNECT response
// (2.2.10): ShareType PIPE, no caching and the pipe access.
func (k *client) connectIPC() {
	k.t.Helper()
	r := k.do(CommandTreeConnect, treeConnectBody(`\\127.0.0.1\IPC$`))
	if r.status != 0 {
		k.t.Fatalf("TREE_CONNECT IPC$ = %#x", r.status)
	}
	if r.body[2] != 0x02 || le16.Uint32(r.body[4:])&^0x8000 != 0x30 || le16.Uint32(r.body[12:]) != tPipeAccess {
		k.t.Fatalf("TREE_CONNECT IPC$ response %x: want PIPE, NO_CACHING, access %#x", r.body, tPipeAccess)
	}
	k.tid = r.treeID
}

// openPipe opens srvsvc with read and write access, as a client does for
// RPC.
func (k *client) openPipe() [16]byte {
	k.t.Helper()
	r, fid := k.open(createReq{name: "srvsvc", access: 0x0012019F, disposition: dispOpen, options: nonDirOpt})
	if r.status != 0 {
		k.t.Fatalf("CREATE srvsvc = %#x", r.status)
	}
	return fid
}

// transceiveBody is an FSCTL_PIPE_TRANSCEIVE request (2.2.31) carrying in.
func transceiveBody(fid [16]byte, in []byte, maxOut uint32) []byte {
	b := ioctlBody(tTransceive, fid, maxOut, 1)
	le16.PutUint32(b[28:], u32(len(in)))
	return append(b, in...)
}

// writeBody is a WRITE request (2.2.21) with the data after the fixed part.
func writeBody(fid [16]byte, data []byte) []byte {
	b := make([]byte, 48)
	le16.PutUint16(b[0:], 49)
	le16.PutUint16(b[2:], 64+48)
	le16.PutUint32(b[4:], u32(len(data)))
	copy(b[16:], fid[:])
	return append(b, data...)
}

// ioctlOutput returns the output buffer of an IOCTL response (2.2.32).
func ioctlOutput(t *testing.T, r resp) []byte {
	t.Helper()
	if len(r.body) < 48 || le16.Uint16(r.body) != 49 {
		t.Fatalf("IOCTL response body %x", r.body)
	}
	off, n := int(le16.Uint32(r.body[32:])), int(le16.Uint32(r.body[36:]))
	if n == 0 {
		return nil
	}
	if le16.Uint32(r.body[28:]) != 0 || off != 64+48 || off-64+n > len(r.body) {
		t.Fatalf("IOCTL InputCount %d OutputOffset %d OutputCount %d in a %d-byte body",
			le16.Uint32(r.body[28:]), off, n, len(r.body))
	}
	return r.body[off-64 : off-64+n]
}

// readData returns the data of a READ response (2.2.20).
func readData(t *testing.T, r resp) []byte {
	t.Helper()
	if len(r.body) < 16 || le16.Uint16(r.body) != 17 || r.body[2] != 0x50 {
		t.Fatalf("READ response body %x", r.body)
	}
	n := int(le16.Uint32(r.body[4:]))
	if 16+n != len(r.body) {
		t.Fatalf("READ DataLength %d in a %d-byte body", n, len(r.body))
	}
	return r.body[16:]
}

// rpcStats counts what a call took.
type rpcStats struct {
	overflows int // responses with STATUS_BUFFER_OVERFLOW
	reads     int
	messages  int
}

// readMessage reads the rest of a message with READs of readLen bytes
// while the server answers STATUS_BUFFER_OVERFLOW.
func (k *client) readMessage(fid [16]byte, msg []byte, status uint32, readLen uint32, st *rpcStats) []byte {
	k.t.Helper()
	for status == StatusBufferOverflow {
		st.overflows++
		r := k.do(CommandRead, readBody(fid, 0, readLen, 0))
		st.reads++
		if r.status != 0 && r.status != StatusBufferOverflow {
			k.t.Fatalf("READ on the pipe = %#x", r.status)
		}
		data := readData(k.t, r)
		if r.status == StatusBufferOverflow && len(data) != int(readLen) {
			k.t.Fatalf("READ returned %d bytes with BUFFER_OVERFLOW, asked %d", len(data), readLen)
		}
		msg = append(msg, data...)
		status = r.status
	}
	st.messages++
	return msg
}

// call sends pdu in an FSCTL_PIPE_TRANSCEIVE with MaxOutputResponse
// maxOut and returns the PDUs of the answer: the transceive output and
// READs complete the first message, and further messages are read while
// the last PDU is a response fragment without PFC_LAST_FRAG.
func (k *client) call(fid [16]byte, pdu []byte, maxOut, readLen uint32) ([][]byte, rpcStats) {
	k.t.Helper()
	var st rpcStats
	r := k.do(CommandIoctl, transceiveBody(fid, pdu, maxOut))
	if r.status != 0 && r.status != StatusBufferOverflow {
		k.t.Fatalf("transceive = %#x", r.status)
	}
	out := ioctlOutput(k.t, r)
	if len(out) > int(maxOut) {
		k.t.Fatalf("transceive output %d bytes, MaxOutputResponse %d", len(out), maxOut)
	}
	pdus := [][]byte{k.readMessage(fid, bytes.Clone(out), r.status, readLen, &st)}
	for {
		last := pdus[len(pdus)-1]
		if len(last) < 4 || last[2] != 2 || last[3]&2 != 0 {
			return pdus, st
		}
		r := k.do(CommandRead, readBody(fid, 0, readLen, 0))
		st.reads++
		if r.status != 0 && r.status != StatusBufferOverflow {
			k.t.Fatalf("READ of the next fragment = %#x", r.status)
		}
		pdus = append(pdus, k.readMessage(fid, bytes.Clone(readData(k.t, r)), r.status, readLen, &st))
	}
}

// ipcSession logs on anonymously at dialect and connects to IPC$.
func ipcSession(t *testing.T, opts Options, dialect uint16) (*Server, *client) {
	t.Helper()
	if opts.Shares == nil {
		opts.Shares = map[string]fs.FS{"Data": testShare(), "Music": testShare()}
	}
	opts.Credits = 16
	s := mustServer(t, opts)
	k := dialClient(t, s, dialect)
	k.login()
	k.connectIPC()
	return s, k
}

// enumerate runs bind and NetrShareEnum level 1 on an open pipe and
// returns the bind_ack and the decoded answer.
func enumerate(t *testing.T, k *client, fid [16]byte, maxOut, readLen uint32, maxRecv uint16) (tPDU, tEnum, rpcStats) {
	t.Helper()
	pdus, _ := k.call(fid, tSrvsvcBind(t, 1, maxRecv), maxOut, readLen)
	if len(pdus) != 1 {
		t.Fatalf("bind answered with %d PDUs", len(pdus))
	}
	ack := tDecodePDU(t, pdus[0])
	if ack.ptype != 12 || len(ack.results) != 1 || ack.results[0] != [2]uint16{} {
		t.Fatalf("bind_ack %+v: want context 0 accepted", ack)
	}
	pdus, st := k.call(fid, tRequest(2, 3, 0, 15, tEnumStub(`\\127.0.0.1`, 1, true)), maxOut, readLen)
	e := tDecodeEnum(t, tReassemble(t, pdus, 2, int(ack.maxXmit)))
	return ack, e, st
}

func TestShareEnum(t *testing.T) {
	t.Parallel()
	defaultList := []ShareInfo{
		{Name: "Data"}, {Name: "Music"},
		{Name: "IPC$", Type: 0x80000003, Remark: "IPC Service"},
	}
	custom := []ShareInfo{
		{Name: "music", Type: 0, Remark: "All the songs"},
		{Name: "secret$", Type: 0x80000000},
		{Name: "Laser", Type: 1, Remark: "2nd floor printer"},
		{Name: "Zürich ☃ 𝄞", Type: 0, Remark: "odd"},
		{Name: "temp", Type: 0x40000000, Remark: string(bytes.Repeat([]byte("long "), 300))},
		{Name: "IPC$", Type: 0x80000003, Remark: "IPC Service"},
	}
	many := make([]ShareInfo, 150)
	for i := range many {
		many[i] = ShareInfo{Name: "share" + string(rune('a'+i%26)) + string(rune('A'+i/26)), Remark: "remark"}
	}
	tests := []struct {
		name      string
		opts      Options
		dialect   uint16
		maxOut    uint32
		readLen   uint32
		maxRecv   uint16
		want      []ShareInfo
		wantXmit  uint16
		manyFrags bool // the response spans several fragments
		overflow  bool // some message needed READs
	}{
		{name: "default list", dialect: Dialect311, maxOut: 4280, readLen: 4280, maxRecv: 4280, want: defaultList, wantXmit: 4280},
		{name: "2.0.2", dialect: Dialect202, maxOut: 4280, readLen: 4280, maxRecv: 4280, want: defaultList, wantXmit: 4280},
		{name: "custom list", opts: Options{ShareList: custom}, dialect: Dialect311, maxOut: 65536, readLen: 4280,
			maxRecv: 0xFFFF, want: custom, wantXmit: 4280},
		{name: "empty list", opts: Options{ShareList: []ShareInfo{}}, dialect: Dialect311, maxOut: 4280, readLen: 4280,
			maxRecv: 4280, wantXmit: 4280},
		{name: "READ continuation", dialect: Dialect311, maxOut: 64, readLen: 40, maxRecv: 4280, want: defaultList,
			wantXmit: 4280, overflow: true},
		{name: "zero MaxOutputResponse", dialect: Dialect210, maxOut: 0, readLen: 4280, maxRecv: 4280, want: defaultList,
			wantXmit: 4280, overflow: true},
		{name: "RPCMaxFrag", opts: Options{RPCMaxFrag: 64}, dialect: Dialect311, maxOut: 4280, readLen: 4280,
			maxRecv: 4280, want: defaultList, wantXmit: 64, manyFrags: true},
		{name: "RPCMaxFrag and READ", opts: Options{RPCMaxFrag: 200, ShareList: custom}, dialect: Dialect300,
			maxOut: 50, readLen: 16, maxRecv: 4280, want: custom, wantXmit: 200, manyFrags: true, overflow: true},
		{name: "client max_recv_frag below the minimum", dialect: Dialect311, maxOut: 65536, readLen: 4280, maxRecv: 100,
			want: defaultList, wantXmit: 1432},
		{name: "many shares", opts: Options{ShareList: many}, dialect: Dialect311, maxOut: 4280, readLen: 4280,
			maxRecv: 4280, want: many, wantXmit: 4280, manyFrags: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := ipcSession(t, tc.opts, tc.dialect)
			fid := k.openPipe()
			ack, e, st := enumerate(t, k, fid, tc.maxOut, tc.readLen, tc.maxRecv)
			if ack.maxXmit != tc.wantXmit || ack.secAddr != `\PIPE\srvsvc` || ack.group == 0 {
				t.Errorf("bind_ack max_xmit_frag %d sec_addr %q group %#x, want %d", ack.maxXmit, ack.secAddr, ack.group, tc.wantXmit)
			}
			if e.status != 0 || e.level != 1 || !e.container || int(e.total) != len(tc.want) || !slices.Equal(e.shares, tc.want) {
				t.Errorf("NetrShareEnum = status %#x level %d total %d shares %+v, want %+v", e.status, e.level, e.total, e.shares, tc.want)
			}
			if !e.resume || e.resumeVal != 0 {
				t.Errorf("ResumeHandle %v %d, want a pointer to 0", e.resume, e.resumeVal)
			}
			if got := st.messages > 1; got != tc.manyFrags {
				t.Errorf("%d response fragments, want several: %v", st.messages, tc.manyFrags)
			}
			if got := st.overflows > 0; got != tc.overflow {
				t.Errorf("%d BUFFER_OVERFLOW answers, want some: %v", st.overflows, tc.overflow)
			}
			r := k.do(CommandClose, closeBody(fid, 1))
			if r.status != 0 || le16.Uint16(r.body[2:]) != 0 {
				t.Errorf("CLOSE = %#x, flags %#x", r.status, le16.Uint16(r.body[2:]))
			}
			if r := k.do(CommandTreeDisconnect, []byte{4, 0, 0, 0}); r.status != 0 {
				t.Errorf("TREE_DISCONNECT = %#x", r.status)
			}

			// The log: the CREATE on IPC$ with its access mask, and every
			// pipe request flagged IPC.
			var creates, ioctls int
			for _, q := range s.Requests() {
				switch q.Command {
				case CommandCreate:
					creates++
					if !q.IPC || q.Name != "srvsvc" || q.DesiredAccess != tPipeAccess || q.CreateOptions != nonDirOpt {
						t.Errorf("CREATE logged %+v", q)
					}
				case CommandIoctl:
					ioctls++
					if !q.IPC || q.CtlCode != tTransceive {
						t.Errorf("IOCTL logged IPC %v CtlCode %#x", q.IPC, q.CtlCode)
					}
				case CommandRead, CommandClose, CommandTreeDisconnect:
					if !q.IPC {
						t.Errorf("command %#x not logged as IPC", q.Command)
					}
				case CommandTreeConnect:
					if q.IPC || q.Path != `\\127.0.0.1\IPC$` {
						t.Errorf("TREE_CONNECT logged IPC %v path %q", q.IPC, q.Path)
					}
				}
			}
			if creates != 1 || ioctls != 2 {
				t.Errorf("logged %d CREATEs and %d IOCTLs, want 1 and 2", creates, ioctls)
			}
		})
	}
}

func TestShareEnumErrors(t *testing.T) {
	t.Parallel()
	srvsvc := func(t *testing.T) []byte { return tSyntax(t, tSrvsvcUUID, 3, 0) }
	ndr := func(t *testing.T) []byte { return tSyntax(t, tNDRUUID, 2, 0) }
	tests := []struct {
		name       string
		ctx        func(t *testing.T) tCtx
		opnum      uint16
		level      uint32
		wantResult [2]uint16
		wantFault  uint32
		wantStatus uint32 // NetrShareEnum return value
	}{
		{name: "wrong interface", wantResult: [2]uint16{2, 1}, opnum: 15, level: 1, wantFault: 0x1C010003,
			ctx: func(t *testing.T) tCtx {
				return tCtx{abstract: tSyntax(t, tLsarpcUUID, 0, 0), transfers: [][]byte{ndr(t)}}
			}},
		{name: "NDR64 only", wantResult: [2]uint16{2, 2}, opnum: 15, level: 1, wantFault: 0x1C010003,
			ctx: func(t *testing.T) tCtx {
				return tCtx{abstract: srvsvc(t), transfers: [][]byte{tSyntax(t, tNDR64UUID, 1, 0)}}
			}},
		{name: "wrong opnum", opnum: 16, level: 1, wantFault: 0x1C010002,
			ctx: func(t *testing.T) tCtx { return tCtx{abstract: srvsvc(t), transfers: [][]byte{ndr(t)}} }},
		{name: "opnum out of srvsvc", opnum: 200, level: 1, wantFault: 0x1C010002,
			ctx: func(t *testing.T) tCtx { return tCtx{abstract: srvsvc(t), transfers: [][]byte{ndr(t)}} }},
		{name: "level 2", opnum: 15, level: 2, wantStatus: 0x7C,
			ctx: func(t *testing.T) tCtx { return tCtx{abstract: srvsvc(t), transfers: [][]byte{ndr(t)}} }},
		{name: "level 502", opnum: 15, level: 502, wantStatus: 0x7C,
			ctx: func(t *testing.T) tCtx { return tCtx{abstract: srvsvc(t), transfers: [][]byte{ndr(t)}} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, k := ipcSession(t, Options{}, Dialect311)
			fid := k.openPipe()
			pdus, _ := k.call(fid, tBind(11, 1, 4280, 4280, tc.ctx(t)), 4280, 4280)
			ack := tDecodePDU(t, pdus[0])
			if ack.ptype != 12 || len(ack.results) != 1 || ack.results[0] != tc.wantResult {
				t.Fatalf("bind_ack PTYPE %d results %v, want %v", ack.ptype, ack.results, tc.wantResult)
			}
			pdus, _ = k.call(fid, tRequest(2, 3, 0, tc.opnum, tEnumStub("", tc.level, false)), 4280, 4280)
			p := tDecodePDU(t, pdus[0])
			if tc.wantFault != 0 {
				if p.ptype != 3 || p.status != tc.wantFault || p.callID != 2 || p.flags&0x20 == 0 {
					t.Fatalf("answer PTYPE %d status %#x call %d flags %#x, want fault %#x", p.ptype, p.status, p.callID, p.flags, tc.wantFault)
				}
				return
			}
			e := tDecodeEnum(t, tReassemble(t, pdus, 2, 4280))
			if e.status != tc.wantStatus || e.level != tc.level || e.container || e.total != 0 || e.resume {
				t.Errorf("answer %+v, want status %#x", e, tc.wantStatus)
			}
		})
	}
}

func TestIPCTreeConnect(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		opts  Options
		l     *login // nil: anonymous
		share string
		want  uint32
	}{
		{name: "anonymous", share: "IPC$"},
		{name: "case", share: "ipc$"},
		{name: "anonymous denied", opts: Options{DenyAnonymousIPC: true}, share: "IPC$", want: StatusAccessDenied},
		{name: "user with DenyAnonymousIPC", opts: Options{DenyAnonymousIPC: true}, l: &login{user: "alice", password: "Wonderland"}, share: "IPC$"},
		{name: "guest with DenyAnonymousIPC", opts: Options{DenyAnonymousIPC: true, MapToGuest: true}, l: &login{user: "nobody", password: "x"}, share: "IPC$"},
		{name: "ShareUsers", opts: Options{ShareUsers: map[string][]string{"ipc$": {"alice"}}}, share: "IPC$", want: StatusAccessDenied},
		{name: "ShareUsers hidden", opts: Options{ShareUsers: map[string][]string{"IPC$": {"alice"}}, HideDeniedShares: true}, share: "IPC$", want: StatusBadNetworkName},
		{name: "disk share unchanged", share: "Data"},
		{name: "unknown share", share: "IPC", want: StatusBadNetworkName},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			opts.Users = testUsers
			opts.Shares = map[string]fs.FS{"Data": testShare()}
			opts.Credits = 16
			s := mustServer(t, opts)
			var k *client
			if tc.l == nil {
				k = dialClient(t, s, Dialect311)
				k.login()
			} else {
				var h []byte
				k, h = tDial(t, s, Dialect311, []uint16{1})
				if res := k.logon(*tc.l, h); res.final.status != 0 {
					t.Fatalf("logon = %#x", res.final.status)
				}
			}
			r := k.do(CommandTreeConnect, treeConnectBody(`\\h\`+tc.share))
			if r.status != tc.want {
				t.Fatalf("TREE_CONNECT = %#x, want %#x", r.status, tc.want)
			}
			if tc.want != 0 {
				return
			}
			wantType, wantFlags, wantAccess := byte(2), uint32(0x30), uint32(tPipeAccess)
			if tc.share == "Data" {
				wantType, wantFlags, wantAccess = 1, 0, 0x001200A9
			}
			if r.body[2] != wantType || le16.Uint32(r.body[4:]) != wantFlags || le16.Uint32(r.body[12:]) != wantAccess {
				t.Errorf("response %x: want type %d flags %#x access %#x", r.body, wantType, wantFlags, wantAccess)
			}
		})
	}
}

func TestPipeCreate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		opts        Options
		c           createReq
		want        uint32
		wantGranted bool
	}{
		{name: "srvsvc", c: createReq{name: "srvsvc", access: tPipeAccess, disposition: dispOpen, options: nonDirOpt}},
		{name: "case", c: createReq{name: "SrvSvc", access: genRead | 0x40000000, disposition: dispOpen}},
		{name: "open if", c: createReq{name: "srvsvc", access: 0x3, disposition: 3}},
		{name: "maximum allowed", c: createReq{name: "srvsvc", access: 0x02000000, disposition: dispOpen}},
		{name: "other pipe", c: createReq{name: "lsarpc", access: tPipeAccess, disposition: dispOpen}, want: StatusObjectNameNotFound},
		{name: "prefixed name", c: createReq{name: `\pipe\srvsvc`, access: tPipeAccess, disposition: dispOpen}, want: StatusObjectNameNotFound},
		{name: "empty name", c: createReq{access: tPipeAccess, disposition: dispOpen}, want: StatusObjectNameNotFound},
		{name: "DenyShareEnum", opts: Options{DenyShareEnum: true}, c: createReq{name: "srvsvc", access: tPipeAccess, disposition: dispOpen},
			want: StatusAccessDenied},
		{name: "DenyShareEnum other pipe", opts: Options{DenyShareEnum: true}, c: createReq{name: "winreg", access: tPipeAccess, disposition: dispOpen},
			want: StatusObjectNameNotFound},
		{name: "directory", c: createReq{name: "srvsvc", access: tPipeAccess, disposition: dispOpen, options: dirOpt}, want: StatusNotADirectory},
		{name: "directory and non-directory", c: createReq{name: "srvsvc", access: tPipeAccess, disposition: dispOpen, options: dirOpt | nonDirOpt},
			want: StatusInvalidParameter},
		{name: "create", c: createReq{name: "srvsvc", access: tPipeAccess, disposition: 2}, want: StatusAccessDenied},
		{name: "bad disposition", c: createReq{name: "srvsvc", access: tPipeAccess, disposition: 6}, want: StatusInvalidParameter},
		{name: "no access", c: createReq{name: "srvsvc", disposition: dispOpen}, want: StatusAccessDenied},
		{name: "delete access", c: createReq{name: "srvsvc", access: 0x00010003, disposition: dispOpen}, want: StatusAccessDenied},
		{name: "bad name offset", c: createReq{rawName: []byte{'s'}, disposition: dispOpen}, want: StatusInvalidParameter},
		{name: "bad contexts", c: createReq{name: "srvsvc", access: 3, disposition: dispOpen, contexts: []byte{1, 2, 3}}, want: StatusInvalidParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := ipcSession(t, tc.opts, Dialect311)
			r, _ := k.open(tc.c)
			if r.status != tc.want {
				t.Fatalf("CREATE = %#x, want %#x", r.status, tc.want)
			}
			log := s.Requests()
			if q := log[len(log)-1]; !q.IPC || q.DesiredAccess != tc.c.access {
				t.Errorf("logged IPC %v DesiredAccess %#x", q.IPC, q.DesiredAccess)
			}
			if tc.want != 0 {
				return
			}
			// 2.2.14 as in [MS-SMB2] 4.4: FILE_OPENED, AllocationSize 4096,
			// EndOfFile 0, FILE_ATTRIBUTE_NORMAL.
			b := r.body
			if le16.Uint32(b[4:]) != 1 || le16.Uint64(b[40:]) != 4096 || le16.Uint64(b[48:]) != 0 || le16.Uint32(b[56:]) != 0x80 {
				t.Errorf("CREATE response %x", b)
			}
		})
	}
}

func TestPipeIO(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		run  func(t *testing.T, k *client, fid [16]byte)
	}{
		{name: "READ on an empty pipe", run: func(t *testing.T, k *client, fid [16]byte) {
			if r := k.do(CommandRead, readBody(fid, 0, 100, 0)); r.status != StatusPipeEmpty {
				t.Errorf("READ = %#x, want STATUS_PIPE_EMPTY", r.status)
			}
		}},
		{name: "WRITE then READ", run: func(t *testing.T, k *client, fid [16]byte) {
			bind := tSrvsvcBind(t, 1, 4280)
			r := k.do(CommandWrite, writeBody(fid, bind))
			if r.status != 0 || le16.Uint16(r.body) != 17 || int(le16.Uint32(r.body[4:])) != len(bind) {
				t.Fatalf("WRITE = %#x body %x", r.status, r.body)
			}
			// MinimumCount over the message: STATUS_END_OF_FILE, and the
			// message stays.
			if r := k.do(CommandRead, readBody(fid, 0, 100, 1000)); r.status != StatusEndOfFile {
				t.Fatalf("READ with MinimumCount = %#x", r.status)
			}
			r = k.do(CommandRead, readBody(fid, 0, 20, 0))
			first := readData(t, r)
			if r.status != StatusBufferOverflow || len(first) != 20 {
				t.Fatalf("READ 20 = %#x, %d bytes", r.status, len(first))
			}
			// A transceive while data is unread fails and writes nothing.
			if r := k.do(CommandIoctl, transceiveBody(fid, bind, 4280)); r.status != StatusPipeBusy {
				t.Errorf("transceive with unread data = %#x, want STATUS_PIPE_BUSY", r.status)
			}
			r = k.do(CommandRead, readBody(fid, 0, 1000, 0))
			ack := tDecodePDU(t, append(first, readData(t, r)...))
			if r.status != 0 || ack.ptype != 12 {
				t.Errorf("READ rest = %#x, PTYPE %d", r.status, ack.ptype)
			}
			if r := k.do(CommandRead, readBody(fid, 0, 100, 0)); r.status != StatusPipeEmpty {
				t.Errorf("READ after the message = %#x", r.status)
			}
		}},
		{name: "PDU split across WRITEs", run: func(t *testing.T, k *client, fid [16]byte) {
			bind := tSrvsvcBind(t, 1, 4280)
			req := tRequest(2, 3, 0, 15, tEnumStub("", 1, false))
			two := append(bytes.Clone(bind), req[:10]...)
			if r := k.do(CommandWrite, writeBody(fid, two)); r.status != 0 {
				t.Fatalf("WRITE = %#x", r.status)
			}
			r := k.do(CommandRead, readBody(fid, 0, 4280, 0))
			if p := tDecodePDU(t, readData(t, r)); r.status != 0 || p.ptype != 12 {
				t.Fatalf("first message = %#x, PTYPE %d, want bind_ack", r.status, p.ptype)
			}
			pdus, _ := k.call(fid, req[10:], 4280, 4280)
			if p := tDecodePDU(t, pdus[0]); p.ptype != 2 || p.callID != 2 {
				t.Errorf("answer to the rest PTYPE %d call %d, want the response", p.ptype, p.callID)
			}
		}},
		{name: "unframeable PDU", run: func(t *testing.T, k *client, fid [16]byte) {
			bad := tSrvsvcBind(t, 9, 4280)
			le16.PutUint16(bad[8:], 10)
			pdus, _ := k.call(fid, bad, 4280, 4280)
			if p := tDecodePDU(t, pdus[0]); p.ptype != 3 || p.status != 0x1C01000B || p.callID != 9 {
				t.Errorf("answer PTYPE %d status %#x call %d", p.ptype, p.status, p.callID)
			}
			// The rest of the input was dropped; the pipe still works.
			if _, e, _ := enumerate(t, k, fid, 4280, 4280, 4280); e.status != 0 {
				t.Errorf("enumeration after the error = %#x", e.status)
			}
		}},
		{name: "partial PDU in a transceive", run: func(t *testing.T, k *client, fid [16]byte) {
			bind := tSrvsvcBind(t, 1, 4280)
			r := k.do(CommandIoctl, transceiveBody(fid, bind[:30], 4280))
			if r.status != 0 || len(ioctlOutput(t, r)) != 0 || le16.Uint32(r.body[32:]) != 0 {
				t.Errorf("transceive of half a PDU = %#x, output %x", r.status, ioctlOutput(t, r))
			}
		}},
		{name: "QUERY_INFO", run: func(t *testing.T, k *client, fid [16]byte) {
			if r := k.do(CommandQueryInfo, queryInfoBody(1, 5, fid, 4096)); r.status != StatusNotSupported {
				t.Errorf("FileStandardInformation = %#x", r.status)
			}
			if r := k.do(CommandQueryInfo, queryInfoBody(2, 1, fid, 4096)); r.status != 0 {
				t.Errorf("FileFsVolumeInformation = %#x", r.status)
			}
		}},
		{name: "QUERY_DIRECTORY", run: func(t *testing.T, k *client, fid [16]byte) {
			if r := k.do(CommandQueryDirectory, queryDirBody(0x25, 0, fid, "*", 4096)); r.status != StatusInvalidParameter {
				t.Errorf("QUERY_DIRECTORY = %#x", r.status)
			}
		}},
		{name: "other FSCTL", run: func(t *testing.T, k *client, fid [16]byte) {
			if r := k.do(CommandIoctl, ioctlBody(0x000900A8, fid, 4096, 1)); r.status != StatusNotAReparsePoint {
				t.Errorf("FSCTL_GET_REPARSE_POINT = %#x", r.status)
			}
		}},
		{name: "WRITE with a bad DataOffset", run: func(t *testing.T, k *client, fid [16]byte) {
			b := writeBody(fid, []byte("x"))
			le16.PutUint16(b[2:], 0xFFF0)
			if r := k.do(CommandWrite, b); r.status != StatusInvalidParameter {
				t.Errorf("WRITE = %#x", r.status)
			}
			if r := k.do(CommandWrite, []byte{49, 0}); r.status != StatusInvalidParameter {
				t.Errorf("short WRITE = %#x", r.status)
			}
		}},
		{name: "WRITE on a closed FileId", run: func(t *testing.T, k *client, fid [16]byte) {
			fid[8]++
			if r := k.do(CommandWrite, writeBody(fid, []byte("x"))); r.status != StatusFileClosed {
				t.Errorf("WRITE = %#x", r.status)
			}
		}},
		{name: "MutateRPC", run: func(t *testing.T, k *client, fid [16]byte) {
			r := k.do(CommandIoctl, transceiveBody(fid, tSrvsvcBind(t, 1, 4280), 4280))
			if out := ioctlOutput(t, r); r.status != 0 || !bytes.Equal(out, []byte{5, 0, 12, 3, 0x10}) {
				t.Errorf("mutated bind_ack = %#x %x", r.status, out)
			}
			// The empty result for the fault queues nothing.
			r = k.do(CommandIoctl, transceiveBody(fid, tRequest(2, 3, 0, 99, nil), 4280))
			if r.status != 0 || len(ioctlOutput(t, r)) != 0 {
				t.Errorf("dropped fault = %#x %x", r.status, ioctlOutput(t, r))
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var opts Options
			if tc.name == "MutateRPC" {
				opts.MutateRPC = func(p []byte) []byte {
					if p[2] == 3 {
						return nil
					}
					return p[:5]
				}
			}
			_, k := ipcSession(t, opts, Dialect311)
			tc.run(t, k, k.openPipe())
		})
	}
}

// TestPipeAccessChecks opens the pipe with too little access, and uses
// disk opens and pipe opens across trees.
func TestPipeAccessChecks(t *testing.T) {
	t.Parallel()
	_, k := ipcSession(t, Options{}, Dialect311)
	ipcTree := k.tid
	readOnly := func() [16]byte {
		r, fid := k.open(createReq{name: "srvsvc", access: 0x1, disposition: dispOpen})
		if r.status != 0 {
			t.Fatalf("CREATE read-only = %#x", r.status)
		}
		return fid
	}()
	if r := k.do(CommandIoctl, transceiveBody(readOnly, tSrvsvcBind(t, 1, 4280), 4280)); r.status != StatusAccessDenied {
		t.Errorf("transceive without write access = %#x", r.status)
	}
	if r := k.do(CommandWrite, writeBody(readOnly, []byte("x"))); r.status != StatusAccessDenied {
		t.Errorf("WRITE without write access = %#x", r.status)
	}
	r, writeOnly := k.open(createReq{name: "srvsvc", access: 0x2, disposition: dispOpen})
	if r.status != 0 {
		t.Fatalf("CREATE write-only = %#x", r.status)
	}
	if r := k.do(CommandRead, readBody(writeOnly, 0, 10, 0)); r.status != StatusAccessDenied {
		t.Errorf("READ without read access = %#x", r.status)
	}

	// Disk shares are unaffected: a file opens and reads, and a transceive
	// or WRITE on it fails as before.
	k.connect("Data")
	file := k.mustOpen(`dir\file.txt`, 0)
	if r := k.do(CommandRead, readBody(file, 0, 100, 0)); r.status != 0 || !bytes.Equal(readData(t, r), []byte("hello")) {
		t.Errorf("READ on Data = %#x", r.status)
	}
	if r := k.do(CommandIoctl, transceiveBody(file, []byte("x"), 100)); r.status != StatusNotSupported {
		t.Errorf("transceive on a file = %#x", r.status)
	}
	if r := k.do(CommandWrite, writeBody(file, []byte("x"))); r.status != StatusAccessDenied {
		t.Errorf("WRITE on Data = %#x", r.status)
	}
	if r := k.do(CommandCreate, createReq{name: "srvsvc", access: genRead, disposition: dispOpen}.body()); r.status != StatusObjectNameNotFound {
		t.Errorf("CREATE srvsvc on Data = %#x", r.status)
	}
	// A pipe used through the disk tree is still a pipe; a file used
	// through IPC$ cannot be written.
	pipeFid := readOnly
	if r := k.do(CommandRead, readBody(pipeFid, 0, 10, 0)); r.status != StatusPipeEmpty {
		t.Errorf("READ of the pipe through Data = %#x", r.status)
	}
	k.tid = ipcTree
	if r := k.do(CommandWrite, writeBody(file, []byte("x"))); r.status != StatusAccessDenied {
		t.Errorf("WRITE of a file through IPC$ = %#x", r.status)
	}
	if r := k.do(CommandClose, closeBody(pipeFid, 1)); r.status != 0 {
		t.Errorf("CLOSE = %#x", r.status)
	}
}

func TestShareEnumSecured(t *testing.T) {
	t.Parallel()
	alice := login{user: "alice", password: "Wonderland"}
	tests := []struct {
		name  string
		setup func(t *testing.T) *client
	}{
		{name: "signed", setup: func(t *testing.T) *client {
			_, k := userSession(t, Options{SigningRequired: true}, Dialect311, alice)
			k.verify = func(r resp) { checkSigned(t, k.signAlg, k.signKey, r.raw) }
			return k
		}},
		{name: "signed 2.1", setup: func(t *testing.T) *client {
			_, k := userSession(t, Options{SigningRequired: true}, Dialect210, alice)
			k.verify = func(r resp) { checkSigned(t, k.signAlg, k.signKey, r.raw) }
			return k
		}},
		{name: "encrypted session", setup: func(t *testing.T) *client {
			_, k, _ := encLogon(t, encSetup{opts: Options{EncryptData: true}, dialect: Dialect311, cipher: CipherAES128GCM})
			k.crypt.on = true
			k.verify = func(r resp) {
				if !k.lastEncrypted {
					t.Errorf("response to command %#x not encrypted", r.command)
				}
			}
			return k
		}},
		{name: "encrypted IPC$", setup: func(t *testing.T) *client {
			_, k, _ := encLogon(t, encSetup{opts: Options{EncryptShares: []string{"IPC$"}}, dialect: Dialect300})
			k.verify = func(r resp) {
				if r.command != CommandTreeConnect && !k.lastEncrypted {
					t.Errorf("response to command %#x not encrypted", r.command)
				}
			}
			return k
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			k := tc.setup(t)
			k.connectIPC()
			if k.crypt != nil {
				k.crypt.on = true
			}
			fid := k.openPipe()
			_, e, st := enumerate(t, k, fid, 64, 40, 4280)
			if e.status != 0 || len(e.shares) < 2 || e.shares[len(e.shares)-1].Name != "IPC$" || st.overflows == 0 {
				t.Errorf("NetrShareEnum = %#x %v, %d overflows", e.status, e.shares, st.overflows)
			}
		})
	}
}
