package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/BeatGlow/fs/internal/dcerpc"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Share types (MS-SRVS section 2.2.2.4). The low bits give the kind; the
// high bits are flags.
const (
	ShareTypeDisk    uint32 = 0x00000000 // STYPE_DISKTREE
	ShareTypePrint   uint32 = 0x00000001 // STYPE_PRINTQ
	ShareTypeDevice  uint32 = 0x00000002 // STYPE_DEVICE
	ShareTypeIPC     uint32 = 0x00000003 // STYPE_IPC
	ShareTypeKind    uint32 = 0x0FFFFFFF // mask for the kind
	ShareTypeSpecial uint32 = 0x80000000 // STYPE_SPECIAL: administrative
	ShareTypeTemp    uint32 = 0x40000000 // STYPE_TEMPORARY
)

// Limits on a share list from the server.
const (
	// maxShares bounds the entries of one NetrShareEnum answer.
	maxShares = 4096

	// maxShareName and maxRemark bound the names and remarks, in UTF-16
	// code units. Windows limits them to 80 (NNLEN) and 256
	// (MAXCOMMENTSZ); the bounds here leave room for other servers.
	maxShareName = 256
	maxRemark    = 1024

	// pipeBuffer is the most a transceive or pipe READ asks for. One
	// credit's worth keeps share listing working on servers without
	// multi-credit support.
	pipeBuffer = 64 << 10

	// pipeAccess opens the srvsvc pipe: RPC requests are written to it
	// and answers read from it. The session's allow-list permits the
	// write bit for this one pipe on IPC$ only.
	pipeAccess = wire.AccessReadData | wire.AccessWriteData | wire.AccessReadAttributes | wire.AccessSynchronize

	// opNetrShareEnum is the operation number of NetrShareEnum (MS-SRVS
	// section 3.1.4.8).
	opNetrShareEnum = 15

	// errorMoreData is ERROR_MORE_DATA: the list was cut short.
	errorMoreData = 0xEA

	// errorAccessDenied is ERROR_ACCESS_DENIED.
	errorAccessDenied = 5
)

// srvsvc is the server service interface, version 3.0 (MS-SRVS section
// 2.1).
var srvsvc = dcerpc.SyntaxID{UUID: dcerpc.MustParseUUID("4b324fc8-1670-01d3-1278-5a47bf6ee188"), Version: 3}

// Share is one entry of a server's share list (SHARE_INFO_1, MS-SRVS
// section 2.2.4.23).
type Share struct {
	Name   string
	Type   uint32
	Remark string
}

// ErrShareEnum wraps the reason a server's share list could not be read
// after the pipe was opened: a bind rejection, an RPC fault or a failure
// code from NetrShareEnum.
var ErrShareEnum = errors.New("smb: share enumeration failed")

// ListShares returns the shares of the server tree is connected to. tree
// must be a connection to IPC$. It opens the srvsvc pipe, binds the
// interface and calls NetrShareEnum at level 1 (MS-SRVS section 3.1.4.8).
// A server that refuses the pipe gives the [*session.StatusError] of the
// CREATE.
func ListShares(ctx context.Context, tree *session.Tree, log logx.Logger) ([]Share, error) {
	r := &wire.CreateRequest{
		DesiredAccess:     pipeAccess,
		ShareAccess:       wire.ShareRead | wire.ShareWrite,
		CreateDisposition: wire.FileOpen,
		CreateOptions:     wire.OptNonDirectoryFile,
		Name:              "srvsvc",
	}
	resps, err := tree.Compound(ctx, tree.Request(wire.CmdCreate, func(b []byte, base int) ([]byte, error) {
		return wire.AppendCreateRequest(b, base, r)
	}))
	if err != nil {
		return nil, err
	}
	if err := statusOf(wire.CmdCreate, resps[0]); err != nil {
		return nil, err
	}
	cr, err := wire.DecodeCreateResponse(resps[0].Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	p := &pipe{tree: tree, id: cr.FileID}
	defer p.close(log)

	rpc, err := dcerpc.Bind(ctx, p, srvsvc)
	if err != nil {
		return nil, rpcError(err)
	}
	stub, err := rpc.Call(ctx, opNetrShareEnum, shareEnumRequest())
	if err != nil {
		return nil, rpcError(err)
	}
	shares, status, err := decodeShareEnum(stub)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrShareEnum, session.ErrProtocol, err)
	}
	switch status {
	case 0:
	case errorMoreData:
		// The client asks for everything, so a cut list is the server's
		// own limit. What arrived is still a valid list.
		log.Debug(ctx, "smb share list cut short by the server", slog.Int("shares", len(shares)))
	case errorAccessDenied:
		// Reported like a refused pipe open, so callers handle one form.
		return nil, &session.StatusError{Command: wire.CmdIoctl, Status: wire.StatusAccessDenied}
	default:
		return nil, fmt.Errorf("%w: NetrShareEnum returned %#x", ErrShareEnum, status)
	}
	return shares, nil
}

// rpcError wraps a DCE/RPC failure; transport errors pass unchanged. A
// broken PDU also matches [session.ErrProtocol], like any other protocol
// violation by the server.
func rpcError(err error) error {
	var fault *dcerpc.FaultError
	switch {
	case errors.Is(err, dcerpc.ErrProtocol):
		return fmt.Errorf("%w: %w: %w", ErrShareEnum, session.ErrProtocol, err)
	case errors.Is(err, dcerpc.ErrBindRejected), errors.As(err, &fault):
		return fmt.Errorf("%w: %w", ErrShareEnum, err)
	}
	return err
}

// shareEnumRequest encodes the NetrShareEnum input (MS-SRVS section
// 3.1.4.8) for level 1:
//
//	ServerName            unique pointer, NULL (this server)
//	InfoStruct            ref pointer to SHARE_ENUM_STRUCT
//	  Level               1
//	  ShareInfo           union, discriminant 1, arm: unique pointer
//	    to SHARE_INFO_1_CONTAINER {EntriesRead 0, Buffer NULL}
//	PreferedMaximumLength 0xFFFFFFFF (everything)
//	ResumeHandle          unique pointer to 0
func shareEnumRequest() []byte {
	var e dcerpc.Encoder
	e.Pointer(false)
	e.Uint32(1)
	e.Uint32(1)
	e.Pointer(true)
	e.Uint32(0)
	e.Pointer(false)
	e.Uint32(0xFFFFFFFF)
	e.Pointer(true)
	e.Uint32(0)
	return e.Bytes()
}

// decodeShareEnum decodes the NetrShareEnum output for level 1 and
// returns the shares and the method's return value.
func decodeShareEnum(stub []byte) ([]Share, uint32, error) {
	d := dcerpc.NewDecoder(stub)
	level, arm := d.Uint32(), d.Uint32()
	if d.Err() == nil && (level != 1 || arm != 1) {
		return nil, 0, fmt.Errorf("level %d answer with arm %d to a level 1 call", level, arm)
	}
	var shares []Share
	if d.Pointer() {
		n := d.Uint32()
		if d.Pointer() {
			count := d.Uint32() // conformant array size
			switch {
			case d.Err() != nil:
				return nil, 0, d.Err()
			case count != n:
				return nil, 0, fmt.Errorf("array of %d for %d entries", count, n)
			case n > maxShares:
				return nil, 0, fmt.Errorf("%d shares, limit %d", n, maxShares)
			case int64(n)*12 > int64(d.Remaining()):
				return nil, 0, fmt.Errorf("%d shares in %d bytes", n, d.Remaining())
			}
			type entry struct{ name, remark bool }
			entries := make([]entry, n)
			shares = make([]Share, n)
			for i := range entries {
				entries[i].name = d.Pointer()
				shares[i].Type = d.Uint32()
				entries[i].remark = d.Pointer()
			}
			// Deferred referents, in the order of their pointers.
			for i, en := range entries {
				if en.name {
					shares[i].Name = d.String(maxShareName)
				}
				if en.remark {
					shares[i].Remark = d.String(maxRemark)
				}
			}
		} else if n != 0 {
			return nil, 0, fmt.Errorf("%d entries without a buffer", n)
		}
	}
	d.Uint32() // TotalEntries
	if d.Pointer() {
		d.Uint32() // ResumeHandle
	}
	status := d.Uint32()
	if err := d.Err(); err != nil {
		return nil, 0, err
	}
	if d.Remaining() != 0 {
		return nil, 0, fmt.Errorf("%d bytes after the return value", d.Remaining())
	}
	return shares, status, nil
}

// pipe is an open named pipe used as a DCE/RPC transport (MS-RPCE section
// 2.1.1.2): FSCTL_PIPE_TRANSCEIVE writes a PDU and returns the start of
// the answer, READ returns the rest.
type pipe struct {
	tree *session.Tree
	id   wire.FileID
}

// Transceive implements [dcerpc.Transport].
func (p *pipe) Transceive(ctx context.Context, pdu []byte) ([]byte, error) {
	r := &wire.IoctlRequest{CtlCode: wire.FsctlPipeTransceive, FileID: p.id, Input: pdu, MaxOutputResponse: pipeBuffer}
	req := p.tree.Request(wire.CmdIoctl, func(b []byte, base int) ([]byte, error) {
		return wire.AppendIoctlRequest(b, base, r)
	})
	req.Size = pipeBuffer
	resps, err := p.tree.Compound(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := pipeStatus(wire.CmdIoctl, resps[0]); err != nil {
		return nil, err
	}
	out, err := wire.DecodeIoctlResponse(resps[0].Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	return checkPipeData(out.Output)
}

// Read implements [dcerpc.Transport].
func (p *pipe) Read(ctx context.Context) ([]byte, error) {
	r := &wire.ReadRequest{FileID: p.id, Length: pipeBuffer}
	req := p.tree.Request(wire.CmdRead, func(b []byte, base int) ([]byte, error) {
		return wire.AppendReadRequest(b, base, r)
	})
	req.Size = pipeBuffer
	resps, err := p.tree.Compound(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := pipeStatus(wire.CmdRead, resps[0]); err != nil {
		return nil, err
	}
	data, err := wire.DecodeReadResponse(resps[0].Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	return checkPipeData(data)
}

// pipeStatus accepts success and STATUS_BUFFER_OVERFLOW, which on a pipe
// means the message continues in the next READ (MS-SMB2 section 3.3.4.4).
func pipeStatus(cmd wire.Command, r *session.Response) error {
	if r.Header.Status == wire.StatusBufferOverflow {
		return nil
	}
	return statusOf(cmd, r)
}

func checkPipeData(b []byte) ([]byte, error) {
	if len(b) == 0 || len(b) > pipeBuffer {
		return nil, fmt.Errorf("%w: %d bytes from the pipe", session.ErrProtocol, len(b))
	}
	return b, nil
}

// close sends CLOSE for the pipe without waiting for the answer.
func (p *pipe) close(log logx.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	req := p.tree.Request(wire.CmdClose, func(b []byte, base int) ([]byte, error) {
		return wire.AppendCloseRequest(b, base, p.id, 0)
	})
	if err := p.tree.Post(ctx, req); err != nil {
		log.Debug(ctx, "smb close not sent", slog.Any(logx.KeyErr, err))
	}
}
