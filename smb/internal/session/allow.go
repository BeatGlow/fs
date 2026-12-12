package session

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/BeatGlow/fs/smb/internal/wire"
)

// allowedCommands is the read-only allow-list: every request the session
// sends is checked against it. WRITE, FLUSH, LOCK, SET_INFO and
// OPLOCK_BREAK are missing on purpose. CHANGE_NOTIFY only reports.
var allowedCommands = map[wire.Command]bool{
	wire.CmdNegotiate:      true,
	wire.CmdSessionSetup:   true,
	wire.CmdLogoff:         true,
	wire.CmdTreeConnect:    true,
	wire.CmdTreeDisconnect: true,
	wire.CmdCreate:         true,
	wire.CmdClose:          true,
	wire.CmdRead:           true,
	wire.CmdIoctl:          true,
	wire.CmdCancel:         true,
	wire.CmdEcho:           true,
	wire.CmdQueryDirectory: true,
	wire.CmdQueryInfo:      true,
	wire.CmdChangeNotify:   true,
}

var le = binary.LittleEndian

// allowedIoctls holds the FSCTL codes the client may send in an IOCTL
// request (MS-FSCC section 2.3, MS-SMB2 section 2.2.31).
var allowedIoctls = map[uint32]bool{
	wire.FsctlPipeTransceive:        true,
	wire.FsctlGetReparsePoint:       true,
	wire.FsctlValidateNegotiateInfo: true,
}

// writeAccess holds every access bit that could change a file, its
// attributes or its security (MS-SMB2 section 2.2.13.1.1), plus
// MAXIMUM_ALLOWED, which grants whatever the server allows.
const writeAccess uint32 = 0x00000002 | // FILE_WRITE_DATA
	0x00000004 | // FILE_APPEND_DATA
	0x00000010 | // FILE_WRITE_EA
	0x00000040 | // FILE_DELETE_CHILD
	0x00000100 | // FILE_WRITE_ATTRIBUTES
	0x00010000 | // DELETE
	0x00040000 | // WRITE_DAC
	0x00080000 | // WRITE_OWNER
	0x02000000 | // MAXIMUM_ALLOWED
	0x10000000 | // GENERIC_ALL
	0x40000000 // GENERIC_WRITE

// optDeleteOnClose is FILE_DELETE_ON_CLOSE in CreateOptions.
const optDeleteOnClose uint32 = 0x00001000

// writablePipe is the one name the client opens with write access: the
// srvsvc named pipe, written to carry DCE/RPC requests (MS-SRVS section
// 2.1). Opening it changes nothing on the server.
const writablePipe = "srvsvc"

// checkCommand reports whether cmd may be sent.
func checkCommand(cmd wire.Command) error {
	if !allowedCommands[cmd] {
		return fmt.Errorf("%w: command %v", errNotAllowed, cmd)
	}
	return nil
}

// checkMessage checks the encoded request msg (header first) against the
// read-only rules, from the bytes that go on the wire rather than from
// what the caller meant to build:
//   - CREATE opens an existing file (FILE_OPEN), never deletes on close,
//     and asks for no write access, except for the srvsvc pipe on a pipe
//     share;
//   - IOCTL carries an allowed FSCTL; FSCTL_PIPE_TRANSCEIVE only on a pipe
//     share and FSCTL_GET_REPARSE_POINT only off one.
func checkMessage(r *Request, msg []byte) error {
	if len(msg) < wire.HeaderSize {
		return fmt.Errorf("%w: %d-byte message", errNotAllowed, len(msg))
	}
	body := msg[wire.HeaderSize:]
	switch r.Command {
	case wire.CmdCreate:
		if len(body) < 56 {
			return fmt.Errorf("%w: %d-byte CREATE", errNotAllowed, len(body))
		}
		access := le.Uint32(body[24:])
		disposition := le.Uint32(body[36:])
		options := le.Uint32(body[40:])
		if disposition != wire.FileOpen || options&optDeleteOnClose != 0 {
			return fmt.Errorf("%w: CREATE disposition %d, options %#x", errNotAllowed, disposition, options)
		}
		if access&writeAccess != 0 && (!r.pipe || !strings.EqualFold(createName(msg, body), writablePipe)) {
			return fmt.Errorf("%w: CREATE with access %#08x", errNotAllowed, access)
		}
	case wire.CmdIoctl:
		if len(body) < 8 {
			return fmt.Errorf("%w: %d-byte IOCTL", errNotAllowed, len(body))
		}
		code := le.Uint32(body[4:])
		ok := allowedIoctls[code]
		switch code {
		case wire.FsctlPipeTransceive:
			ok = r.pipe
		case wire.FsctlGetReparsePoint:
			ok = !r.pipe
		}
		if !ok {
			return fmt.Errorf("%w: FSCTL %#08x", errNotAllowed, code)
		}
	}
	return nil
}

// createName returns the name a CREATE request opens, or "" when it
// cannot be read.
func createName(msg, body []byte) string {
	off, n := int(le.Uint16(body[44:])), int(le.Uint16(body[46:]))
	if off < wire.HeaderSize || off+n > len(msg) {
		return ""
	}
	name, err := wire.DecodeUTF16(msg[off : off+n])
	if err != nil {
		return ""
	}
	return name
}
