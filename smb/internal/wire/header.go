package wire

import (
	"bytes"
	"fmt"
)

// HeaderSize is the size in bytes of the SMB2 packet header (MS-SMB2
// section 2.2.1).
const HeaderSize = 64

// Protocol identifiers in the first four bytes of a message. On the wire
// they are 0xFE, 0xFD or 0xFC followed by 'S', 'M', 'B'.
var (
	ProtocolSMB2        = []byte{0xFE, 'S', 'M', 'B'}
	ProtocolTransform   = []byte{0xFD, 'S', 'M', 'B'}
	ProtocolCompression = []byte{0xFC, 'S', 'M', 'B'}
)

// Command is an SMB2 command code (MS-SMB2 section 2.2.1.2).
type Command uint16

// Command codes.
const (
	CmdNegotiate      Command = 0x0000
	CmdSessionSetup   Command = 0x0001
	CmdLogoff         Command = 0x0002
	CmdTreeConnect    Command = 0x0003
	CmdTreeDisconnect Command = 0x0004
	CmdCreate         Command = 0x0005
	CmdClose          Command = 0x0006
	CmdFlush          Command = 0x0007
	CmdRead           Command = 0x0008
	CmdWrite          Command = 0x0009
	CmdLock           Command = 0x000A
	CmdIoctl          Command = 0x000B
	CmdCancel         Command = 0x000C
	CmdEcho           Command = 0x000D
	CmdQueryDirectory Command = 0x000E
	CmdChangeNotify   Command = 0x000F
	CmdQueryInfo      Command = 0x0010
	CmdSetInfo        Command = 0x0011
	CmdOplockBreak    Command = 0x0012
	CmdServerToClient Command = 0x0013
)

var commandNames = [...]string{
	"NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT",
	"CREATE", "CLOSE", "FLUSH", "READ", "WRITE", "LOCK", "IOCTL", "CANCEL",
	"ECHO", "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO",
	"OPLOCK_BREAK", "SERVER_TO_CLIENT_NOTIFICATION",
}

// String returns the command name from the specification, or its number.
func (c Command) String() string {
	if int(c) < len(commandNames) {
		return commandNames[c]
	}
	return fmt.Sprintf("Command(0x%04x)", uint16(c))
}

// Header flags (MS-SMB2 section 2.2.1.2).
const (
	FlagServerToRedir     uint32 = 0x00000001
	FlagAsyncCommand      uint32 = 0x00000002
	FlagRelatedOperations uint32 = 0x00000004
	FlagSigned            uint32 = 0x00000008
	FlagPriorityMask      uint32 = 0x00000070
	FlagDFSOperations     uint32 = 0x10000000
	FlagReplayOperation   uint32 = 0x20000000
)

// UnsolicitedMessageID is the MessageId of a message that answers no
// request, such as an oplock break notification.
const UnsolicitedMessageID = 0xFFFFFFFFFFFFFFFF

// Header is an SMB2 packet header, either form. When FlagAsyncCommand is set
// AsyncID is used and TreeID is not on the wire; otherwise the reverse.
type Header struct {
	// CreditCharge is the number of credits the request consumes.
	CreditCharge uint16

	// Status is the NTSTATUS of a response. In a 3.x request the same four
	// bytes carry ChannelSequence; this client always sends zero.
	Status Status

	// Command is the command code.
	Command Command

	// Credits is CreditRequest in a request and CreditResponse in a
	// response.
	Credits uint16

	// Flags holds the Flag* bits.
	Flags uint32

	// NextCommand is the offset from this header to the next one in a
	// compound chain, or 0.
	NextCommand uint32

	// MessageID identifies the request and its response.
	MessageID uint64

	// AsyncID identifies an asynchronous operation (async form only).
	AsyncID uint64

	// TreeID identifies the tree connect (sync form only).
	TreeID uint32

	// SessionID identifies the session.
	SessionID uint64

	// Signature is the message signature, zero when unsigned.
	Signature [16]byte
}

// IsResponse reports whether the header carries FlagServerToRedir.
func (h *Header) IsResponse() bool { return h.Flags&FlagServerToRedir != 0 }

// IsAsync reports whether the header has the async form.
func (h *Header) IsAsync() bool { return h.Flags&FlagAsyncCommand != 0 }

// AppendHeader appends the 64-byte encoding of h to b.
func AppendHeader(b []byte, h *Header) []byte {
	b = append(b, ProtocolSMB2...)
	b = le.AppendUint16(b, HeaderSize)
	b = le.AppendUint16(b, h.CreditCharge)
	b = le.AppendUint32(b, uint32(h.Status))
	b = le.AppendUint16(b, uint16(h.Command))
	b = le.AppendUint16(b, h.Credits)
	b = le.AppendUint32(b, h.Flags)
	b = le.AppendUint32(b, h.NextCommand)
	b = le.AppendUint64(b, h.MessageID)
	if h.IsAsync() {
		b = le.AppendUint64(b, h.AsyncID)
	} else {
		b = le.AppendUint32(b, 0) // Reserved
		b = le.AppendUint32(b, h.TreeID)
	}
	b = le.AppendUint64(b, h.SessionID)
	return append(b, h.Signature[:]...)
}

// DecodeHeader decodes the SMB2 header at the start of msg. It checks the
// protocol identifier and StructureSize; the caller checks everything that
// depends on the request.
func DecodeHeader(msg []byte) (Header, error) {
	var h Header
	if len(msg) < HeaderSize {
		return h, fmt.Errorf("header: %d bytes: %w", len(msg), ErrShort)
	}
	if !bytes.Equal(msg[:4], ProtocolSMB2) {
		return h, fmt.Errorf("header: protocol id % x: %w", msg[:4], ErrMalformed)
	}
	if size := le.Uint16(msg[4:]); size != HeaderSize {
		return h, fmt.Errorf("header: StructureSize %d: %w", size, ErrMalformed)
	}
	h.CreditCharge = le.Uint16(msg[6:])
	h.Status = Status(le.Uint32(msg[8:]))
	h.Command = Command(le.Uint16(msg[12:]))
	h.Credits = le.Uint16(msg[14:])
	h.Flags = le.Uint32(msg[16:])
	h.NextCommand = le.Uint32(msg[20:])
	h.MessageID = le.Uint64(msg[24:])
	if h.IsAsync() {
		h.AsyncID = le.Uint64(msg[32:])
	} else {
		h.TreeID = le.Uint32(msg[36:])
	}
	h.SessionID = le.Uint64(msg[40:])
	copy(h.Signature[:], msg[48:64])
	return h, nil
}
