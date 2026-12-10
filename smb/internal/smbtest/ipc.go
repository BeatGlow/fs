package smbtest

import (
	"slices"
	"strings"
)

// The IPC$ share and its one named pipe, srvsvc ([MS-SMB2] 3.3.5.7,
// 3.3.5.9, 3.3.5.12, 3.3.5.13 and 3.3.5.15.3, [MS-FSCC] 2.3.47 and
// 2.3.48): a message-mode pipe whose server end is the DCE/RPC server of
// rpc.go.

const (
	// ipcShare is the name of the pipe share every server has.
	ipcShare = "IPC$"

	// srvsvcPipe is the only pipe name on IPC$, matched ignoring case.
	srvsvcPipe = "srvsvc"

	shareTypePipe      = 0x02 // 2.2.10 SMB2_SHARE_TYPE_PIPE
	shareFlagNoCaching = 0x30 // 2.2.10 SMB2_SHAREFLAG_NO_CACHING

	fsctlPipeTransceive uint32 = 0x0011C017 // 2.2.31 FSCTL_PIPE_TRANSCEIVE

	attrNormal uint32 = 0x00000080 // [MS-FSCC] 2.6 FILE_ATTRIBUTE_NORMAL

	// pipeAllocation is the AllocationSize of a pipe in the CREATE
	// response, as in the example of [MS-SMB2] 4.4.
	pipeAllocation = 4096
)

// pipeAccess is what a session may do on a pipe: read and write its data,
// EAs and attributes, plus READ_CONTROL and SYNCHRONIZE. It is also the
// TREE_CONNECT MaximalAccess of IPC$.
const pipeAccess = fileReadData | fileWriteData | fileAppendData | fileReadEA | fileWriteEA |
	fileReadAttributes | fileWriteAttributes | readControl | synchronize

// NTSTATUS values of named pipes ([MS-ERREF] 2.3.1).
const (
	StatusPipeBusy  uint32 = 0xC00000AE // STATUS_PIPE_BUSY
	StatusPipeEmpty uint32 = 0xC00000D9 // STATUS_PIPE_EMPTY
)

// pipe is the state of an open of the srvsvc pipe: the bytes written that
// do not yet form a whole PDU, the messages (PDUs) waiting to be read and
// the RPC association.
type pipe struct {
	in  []byte
	out [][]byte // the messages after the one being read
	cur []byte   // the unread rest of the message being read
	rpc rpcState
}

// shareList returns the entries NetrShareEnum reports: Options.ShareList
// if set, otherwise the keys of Options.Shares as disk shares sorted by
// name, then IPC$.
func (o *Options) shareList() []ShareInfo {
	if o.ShareList != nil {
		return o.ShareList
	}
	names := make([]string, 0, len(o.Shares))
	for name := range o.Shares {
		names = append(names, name)
	}
	slices.Sort(names)
	list := make([]ShareInfo, 0, len(names)+1)
	for _, name := range names {
		list = append(list, ShareInfo{Name: name, Type: STypeDiskTree})
	}
	return append(list, ShareInfo{Name: ipcShare, Type: STypeIPC | STypeSpecial, Remark: "IPC Service"})
}

// pipeCreate processes CREATE on IPC$ (3.3.5.9): only FILE_OPEN or
// FILE_OPEN_IF of srvsvc succeeds, and not with Options.DenyShareEnum.
func (c *conn) pipeCreate(ctx *reqCtx, sess *session, tr *tree) result {
	body := ctx.body
	if !checkBody(body, 57) {
		return fail(StatusInvalidParameter)
	}
	desired := le.Uint32(body[24:])
	disposition := le.Uint32(body[36:])
	options := le.Uint32(body[40:])
	nameOff, nameLen := int(le.Uint16(body[44:])), int(le.Uint16(body[46:]))
	rawName, valid := span(ctx.msg, nameOff, nameLen)
	if !valid || nameLen%2 != 0 || (nameLen > 0 && nameOff < headerSize+56) {
		return fail(StatusInvalidParameter)
	}
	if le.Uint32(body[4:]) > 3 || disposition > maxDisposAll {
		return fail(StatusInvalidParameter)
	}
	if options&fileDirectoryFile != 0 && options&fileNonDirectoryFile != 0 {
		return fail(StatusInvalidParameter)
	}
	if _, valid := createContexts(ctx.msg, int(le.Uint32(body[48:])), int(le.Uint32(body[52:]))); !valid {
		return fail(StatusInvalidParameter)
	}
	if !strings.EqualFold(fromUTF16le(rawName), srvsvcPipe) {
		return fail(StatusObjectNameNotFound)
	}
	granted := pipeGranted(desired)
	switch {
	case c.s.opts.DenyShareEnum:
		return fail(StatusAccessDenied)
	case options&fileDirectoryFile != 0:
		return fail(StatusNotADirectory)
	case disposition != fileOpen && disposition != fileOpenIf:
		return fail(StatusAccessDenied)
	case granted == 0 || desired&^(pipeAccess|genericRead|genericWrite|maximumAllowed|fileExecute) != 0:
		return fail(StatusAccessDenied)
	}

	o := &open{
		persistent: c.s.newID(),
		volatile:   c.s.newID(),
		tree:       tr,
		path:       srvsvcPipe,
		granted:    granted,
		pipe:       &pipe{},
	}
	sess.opens[o.volatile] = o
	le.PutUint64(ctx.usedFile[0:], o.persistent)
	le.PutUint64(ctx.usedFile[8:], o.volatile)
	ctx.fileValid = true

	// 2.2.14 as in the example of 4.4: FILE_OPENED, no times, a
	// 4096-byte allocation, no data and FILE_ATTRIBUTE_NORMAL.
	b := make([]byte, 88)
	le.PutUint16(b[0:], 89)
	le.PutUint32(b[4:], 1) // FILE_OPENED
	le.PutUint64(b[40:], pipeAllocation)
	le.PutUint32(b[56:], attrNormal)
	copy(b[64:80], ctx.usedFile[:])
	return ok(b)
}

// pipeGranted maps a DesiredAccess onto what a pipe allows, expanding the
// generic rights as 2.2.13.1.1 lists.
func pipeGranted(desired uint32) uint32 {
	d := desired
	if d&genericRead != 0 {
		d |= fileReadData | fileReadAttributes | fileReadEA | synchronize | readControl
	}
	if d&genericWrite != 0 {
		d |= fileWriteData | fileAppendData | fileWriteAttributes | fileWriteEA | synchronize | readControl
	}
	if d&maximumAllowed != 0 {
		d |= pipeAccess
	}
	return d & pipeAccess
}

// write feeds bytes written to the pipe to the RPC server: every complete
// PDU is processed at once and its answers are queued as messages. A
// frag_length below the common header size cannot be framed; the server
// then discards what it holds and answers with a protocol error fault.
func (c *conn) pipeWrite(o *open, data []byte) {
	p := o.pipe
	p.in = append(p.in, data...)
	h := &rpcHandler{
		shares:   c.s.opts.shareList(),
		newGroup: func() uint32 { return uint32(c.s.newID()) }, //nolint:gosec // any non-zero value will do
		maxFrag:  c.s.opts.RPCMaxFrag,
	}
	for len(p.in) >= rpcCommonSize {
		n := pduLength(p.in)
		if n < rpcCommonSize {
			order, _ := pduOrder(p.in)
			p.queue(c.s.opts.MutateRPC, faultPDU(order.Uint32(p.in[12:]), 0, ncaProtoError))
			p.in = nil
			p.rpc.call = nil
			return
		}
		if len(p.in) < n {
			return
		}
		pdu := p.in[:n:n]
		p.in = p.in[n:]
		for _, out := range p.rpc.handle(h, pdu) {
			p.queue(c.s.opts.MutateRPC, out)
		}
	}
	if len(p.in) == 0 {
		p.in = nil
	}
}

// queue appends a PDU to the pipe's output after Options.MutateRPC. An
// empty result queues nothing.
func (p *pipe) queue(mutate func([]byte) []byte, pdu []byte) {
	if mutate != nil {
		pdu = mutate(slices.Clone(pdu))
	}
	if len(pdu) > 0 {
		p.out = append(p.out, pdu)
	}
}

// pending reports whether the pipe holds unread data.
func (p *pipe) pending() bool {
	return len(p.cur) > 0 || len(p.out) > 0
}

// read takes up to n bytes of the next message (3.3.5.12 on a named pipe).
// more reports that the message goes on, which the response signals with
// STATUS_BUFFER_OVERFLOW (2.2.20). It returns nil and false when there is
// nothing to read.
func (p *pipe) read(n uint32) (data []byte, more bool) {
	if len(p.cur) == 0 {
		if len(p.out) == 0 {
			return nil, false
		}
		p.cur, p.out = p.out[0], p.out[1:]
	}
	k := min(len(p.cur), int(min(n, maxFrame)))
	data, p.cur = p.cur[:k], p.cur[k:]
	return data, len(p.cur) > 0
}

// pipeRead answers READ on a pipe open. With nothing to read it fails with
// STATUS_PIPE_EMPTY rather than block.
func pipeRead(o *open, length, minCount uint32) result {
	p := o.pipe
	if !p.pending() {
		return fail(StatusPipeEmpty)
	}
	next := p.cur
	if len(next) == 0 {
		next = p.out[0]
	}
	if uint64(min(len(next), int(min(length, maxFrame)))) < uint64(minCount) {
		return fail(StatusEndOfFile) // 3.3.5.12; the message stays unread
	}
	data, more := p.read(length)
	var status uint32
	if more {
		status = StatusBufferOverflow
	}
	b := make([]byte, 16, 16+len(data))
	le.PutUint16(b[0:], 17)
	b[2] = readDataOffset
	le.PutUint32(b[4:], len32(len(data)))
	return result{status: status, body: append(b, data...)}
}

// pipeWriteReq processes WRITE (3.3.5.13) on IPC$: the data goes to the
// pipe of an open with write access. Any other open fails with
// STATUS_ACCESS_DENIED, as WRITE does on the read-only disk shares.
func (c *conn) pipeWriteReq(ctx *reqCtx, sess *session) result {
	body := ctx.body
	if !checkBody(body, 49) {
		return fail(StatusInvalidParameter)
	}
	fid, status := ctx.fileID(16)
	if status != 0 {
		return fail(status)
	}
	o, status := lookupOpen(sess, fid)
	if status != 0 {
		return fail(status)
	}
	if o.pipe == nil || o.granted&fileWriteData == 0 {
		return fail(StatusAccessDenied)
	}
	length := le.Uint32(body[4:])
	data, valid := span(ctx.msg, int(le.Uint16(body[2:])), int(length))
	if !valid || length > c.s.opts.MaxWriteSize || !c.checkCharge(ctx.h, uint64(length)) {
		return fail(StatusInvalidParameter)
	}
	c.pipeWrite(o, data)
	// 2.2.22: StructureSize 17 and Count.
	b := make([]byte, 16)
	le.PutUint16(b[0:], 17)
	le.PutUint32(b[4:], length)
	return ok(b)
}

// pipeTransceive answers FSCTL_PIPE_TRANSCEIVE (3.3.5.15.3): it writes the
// input buffer to the pipe and reads one message of at most maxOut bytes
// back. A longer message is cut with STATUS_BUFFER_OVERFLOW and the rest
// is left for READ. A pipe that still holds unread data fails with
// STATUS_PIPE_BUSY ([MS-FSCC] 2.3.48) and the input is not written.
func (c *conn) pipeTransceive(o *open, fid [16]byte, in []byte, maxOut uint32) result {
	if o.granted&(fileReadData|fileWriteData) != fileReadData|fileWriteData {
		return fail(StatusAccessDenied)
	}
	if o.pipe.pending() {
		return fail(StatusPipeBusy)
	}
	c.pipeWrite(o, in)
	out, more := o.pipe.read(maxOut)
	var status uint32
	if more {
		status = StatusBufferOverflow
	}
	// 2.2.32: InputCount 0, and the output right after the fixed part
	// (InputOffset + InputCount rounded up to 8).
	b := make([]byte, 48, 48+len(out))
	le.PutUint16(b[0:], 49)
	le.PutUint32(b[4:], fsctlPipeTransceive)
	copy(b[8:24], fid[:])
	le.PutUint32(b[24:], headerSize+48) // InputOffset
	if len(out) > 0 {
		le.PutUint32(b[32:], headerSize+48) // OutputOffset
	}
	le.PutUint32(b[36:], len32(len(out)))
	return result{status: status, body: append(b, out...)}
}
