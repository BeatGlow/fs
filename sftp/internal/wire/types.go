package wire

import "fmt"

// Version is the only protocol version this package speaks.
const Version = 3

// Type is the SFTP packet type byte.
type Type uint8

// Packet types from draft-ietf-secsh-filexfer-02 §3. Only the types the
// read-only subset needs have a message struct; the rest are named so that a
// server can report them.
const (
	TypeInit          Type = 1
	TypeVersion       Type = 2
	TypeOpen          Type = 3
	TypeClose         Type = 4
	TypeRead          Type = 5
	TypeWrite         Type = 6
	TypeLStat         Type = 7
	TypeFStat         Type = 8
	TypeSetStat       Type = 9
	TypeFSetStat      Type = 10
	TypeOpenDir       Type = 11
	TypeReadDir       Type = 12
	TypeRemove        Type = 13
	TypeMkdir         Type = 14
	TypeRmdir         Type = 15
	TypeRealPath      Type = 16
	TypeStat          Type = 17
	TypeRename        Type = 18
	TypeReadLink      Type = 19
	TypeSymlink       Type = 20
	TypeStatus        Type = 101
	TypeHandle        Type = 102
	TypeData          Type = 103
	TypeName          Type = 104
	TypeAttrs         Type = 105
	TypeExtended      Type = 200
	TypeExtendedReply Type = 201
)

var typeNames = map[Type]string{
	TypeInit: "INIT", TypeVersion: "VERSION", TypeOpen: "OPEN", TypeClose: "CLOSE",
	TypeRead: "READ", TypeWrite: "WRITE", TypeLStat: "LSTAT", TypeFStat: "FSTAT",
	TypeSetStat: "SETSTAT", TypeFSetStat: "FSETSTAT", TypeOpenDir: "OPENDIR",
	TypeReadDir: "READDIR", TypeRemove: "REMOVE", TypeMkdir: "MKDIR", TypeRmdir: "RMDIR",
	TypeRealPath: "REALPATH", TypeStat: "STAT", TypeRename: "RENAME",
	TypeReadLink: "READLINK", TypeSymlink: "SYMLINK", TypeStatus: "STATUS",
	TypeHandle: "HANDLE", TypeData: "DATA", TypeName: "NAME", TypeAttrs: "ATTRS",
	TypeExtended: "EXTENDED", TypeExtendedReply: "EXTENDED_REPLY",
}

// String returns the draft's name without the SSH_FXP_ prefix.
func (t Type) String() string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return fmt.Sprintf("Type(%d)", uint8(t))
}

// Status is the code carried by a STATUS packet.
type Status uint32

// Status codes from draft-ietf-secsh-filexfer-02 §7.
const (
	StatusOK               Status = 0
	StatusEOF              Status = 1
	StatusNoSuchFile       Status = 2
	StatusPermissionDenied Status = 3
	StatusFailure          Status = 4
	StatusBadMessage       Status = 5
	StatusNoConnection     Status = 6
	StatusConnectionLost   Status = 7
	StatusOpUnsupported    Status = 8
)

var statusNames = [...]string{
	"OK", "EOF", "NO_SUCH_FILE", "PERMISSION_DENIED", "FAILURE", "BAD_MESSAGE",
	"NO_CONNECTION", "CONNECTION_LOST", "OP_UNSUPPORTED",
}

// String returns the draft's name without the SSH_FX_ prefix.
func (s Status) String() string {
	if int(s) < len(statusNames) {
		return statusNames[s]
	}
	return fmt.Sprintf("Status(%d)", uint32(s))
}

// Open flags (pflags) from draft-ietf-secsh-filexfer-02 §6.3. A read-only
// client only ever sends [FlagRead].
const (
	FlagRead   uint32 = 0x00000001
	FlagWrite  uint32 = 0x00000002
	FlagAppend uint32 = 0x00000004
	FlagCreat  uint32 = 0x00000008
	FlagTrunc  uint32 = 0x00000010
	FlagExcl   uint32 = 0x00000020
)

// Attribute flags from draft-ietf-secsh-filexfer-02 §5.
const (
	AttrSize        uint32 = 0x00000001
	AttrUIDGID      uint32 = 0x00000002
	AttrPermissions uint32 = 0x00000004
	AttrACModTime   uint32 = 0x00000008
	AttrExtended    uint32 = 0x80000000

	attrKnown = AttrSize | AttrUIDGID | AttrPermissions | AttrACModTime | AttrExtended
)

// Permission type bits (POSIX st_mode) that servers put in the permissions
// attribute. The draft does not specify them but every common server sends
// them.
const (
	ModeTypeMask uint32 = 0o170000
	ModeSocket   uint32 = 0o140000
	ModeSymlink  uint32 = 0o120000
	ModeRegular  uint32 = 0o100000
	ModeBlock    uint32 = 0o060000
	ModeDir      uint32 = 0o040000
	ModeChar     uint32 = 0o020000
	ModeFIFO     uint32 = 0o010000
)

// ExtLimits is the name of the OpenSSH limits extension.
const ExtLimits = "limits@openssh.com"

// MaxHandleLen is the longest handle the draft allows (§7).
const MaxHandleLen = 256
