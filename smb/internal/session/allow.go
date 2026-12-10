package session

import (
	"fmt"

	"github.com/BeatGlow/fs/smb/internal/wire"
)

// allowedCommands is the read-only allow-list: every request the session
// sends is checked against it. WRITE, FLUSH, LOCK, SET_INFO, CHANGE_NOTIFY
// and OPLOCK_BREAK are missing on purpose.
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
}

// FSCTL codes the client may send in an IOCTL request (MS-FSCC section
// 2.3, MS-SMB2 section 2.2.31).
const (
	FsctlPipeTransceive        uint32 = 0x0011C017
	FsctlGetReparsePoint       uint32 = 0x000900A8
	FsctlValidateNegotiateInfo uint32 = 0x00140204
)

var allowedIoctls = map[uint32]bool{
	FsctlPipeTransceive:        true,
	FsctlGetReparsePoint:       true,
	FsctlValidateNegotiateInfo: true,
}

// checkCommand reports whether cmd may be sent.
func checkCommand(cmd wire.Command) error {
	if !allowedCommands[cmd] {
		return fmt.Errorf("%w: command %v", ErrNotAllowed, cmd)
	}
	return nil
}

// checkIoctl reports whether an IOCTL with this control code may be sent.
func checkIoctl(code uint32) error {
	if !allowedIoctls[code] {
		return fmt.Errorf("%w: FSCTL %#08x", ErrNotAllowed, code)
	}
	return nil
}
