package proto

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
)

// ErrVersionUnsupported is wrapped by a backend's Dial when the server does
// not speak the requested protocol version. The caller may try the next
// version.
var ErrVersionUnsupported = errors.New("proto: protocol version unsupported")

// Handle is an opaque server file handle.
type Handle []byte

// FileType is the kind of a file object.
type FileType uint8

// File types. TypeOther covers devices, sockets, FIFOs and named-attribute
// directories.
const (
	TypeOther FileType = iota
	TypeRegular
	TypeDir
	TypeSymlink
)

// Attr holds the attributes of a file object.
type Attr struct {
	Type FileType

	// Mode holds permission bits only; the FS layer adds the type bits.
	Mode         fs.FileMode
	Size, FileID uint64
	NLink        uint32

	// Owner and Group are "user@domain" or numeric strings in v4 and
	// decimal uid/gid in v3.
	Owner, Group        string
	ATime, MTime, CTime time.Time
	FSID                [2]uint64

	// Change is the v4 change attribute; v3 derives it from the ctime.
	Change uint64
}

// Entry is a resolved path component.
type Entry struct {
	Name   string
	Handle Handle
	Attr   Attr
}

// DirEntry is one directory entry. Handle and [Attr] are nil when the server
// did not return them.
type DirEntry struct {
	Name   string
	Cookie uint64
	Handle Handle
	Attr   *Attr
}

// Backend is a read-only NFS protocol backend. All methods are safe for
// concurrent use.
type Backend interface {
	// Version reports the protocol version, for example "4.1".
	Version() string
	// Root returns the export root.
	Root(ctx context.Context) (Entry, error)
	// LookupPath resolves names one component at a time starting at dir
	// and returns the entries it resolved. On failure it returns the
	// resolved prefix together with the error for the next component, so
	// the caller can detect symlinks and non-directories by component Type.
	LookupPath(ctx context.Context, dir Handle, names []string) ([]Entry, error)
	// GetAttr returns the attributes of h.
	GetAttr(ctx context.Context, h Handle) (Attr, error)
	// ReadDir lists a directory. Pass cookie 0 and a zero verf to start;
	// pass the last cookie and the returned next verifier to continue.
	// maxBytes bounds the size of the reply.
	ReadDir(ctx context.Context, dir Handle, cookie uint64, verf [8]byte, maxBytes uint32) (ents []DirEntry, next [8]byte, eof bool, err error)
	// ReadLink returns the target of a symlink.
	ReadLink(ctx context.Context, h Handle) (string, error)
	// Read is a stateless read of up to n bytes at off.
	Read(ctx context.Context, h Handle, off uint64, n uint32) (data []byte, eof bool, err error)
	// Open returns a reader for h that holds server state where the
	// protocol needs it.
	Open(ctx context.Context, h Handle) (OpenFile, error)
	// MaxRead is the largest read the backend issues, already capped by
	// the configured limit.
	MaxRead() uint32
	// Ping makes one NULL call (procedure 0) on the current connection. It
	// takes the path of any other call, so a broken connection is replaced
	// first, and it is bounded by the call timeout and ctx.
	Ping(ctx context.Context) error
	// Close releases server state and closes the connections.
	Close(ctx context.Context) error
}

// OpenFile is a reader returned by [Backend.Open].
type OpenFile interface {
	// ReadAt fills p from offset off. eof reports that the end of the file
	// was reached; n may be less than len(p) only then or on error.
	ReadAt(ctx context.Context, p []byte, off int64) (n int, eof bool, err error)
	// Close releases the file.
	Close(ctx context.Context) error
}

// Config carries the connection settings from nfs.Options to a backend.
// The nfs package fills every field; a backend treats zero values as
// "unlimited" or "none".
type Config struct {
	Addr   string // host:port
	Export string // absolute export path on the server

	UID, GID  uint32
	GIDs      []uint32
	Anonymous bool // use AUTH_NONE instead of AUTH_SYS

	DialTimeout  time.Duration
	CallTimeout  time.Duration
	RetryTimeout time.Duration // how long to retry DELAY/GRACE answers

	// MountPort is the TCP port of the MOUNT service (NFSv3 only). Zero
	// asks the portmapper at PortmapAddr.
	MountPort uint16

	// PortmapAddr is the host:port of the portmapper (NFSv3 only). Empty
	// means port 111 of Addr's host. Tests point it at a fake server.
	PortmapAddr string

	MaxOpenFiles  int
	MaxInFlight   int
	MaxReadSize   uint32
	MaxRecordSize uint32

	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger logx.Logger

	// OnConn, when set, hears about the connection being replaced; see
	// [ConnEvent]. It must not block. A backend calls it from the goroutine
	// of the call that replaces the connection.
	OnConn func(ev ConnEvent, err error)
}

// ConnEvent is a change in the transport that a backend reports through
// [Config.OnConn].
type ConnEvent uint8

// Connection events.
const (
	// ConnReconnecting means the connection broke and a new one is being
	// dialed. err is why the old one failed, if known.
	ConnReconnecting ConnEvent = iota

	// ConnRestored means the new connection answered a NULL call.
	ConnRestored

	// ConnGaveUp means redialing failed and the retry budget ran out. err
	// is the last dial or NULL error. A redial that ends because the
	// caller's context ended or the backend closed reports nothing.
	ConnGaveUp
)

// Common status values shared by NFSv3 and NFSv4. They are the numbers of
// the Unix errno family that both protocols reuse.
const (
	StatusPerm        uint32 = 1
	StatusNoEnt       uint32 = 2
	StatusAccess      uint32 = 13
	StatusExist       uint32 = 17
	StatusNotDir      uint32 = 20
	StatusIsDir       uint32 = 21
	StatusInval       uint32 = 22
	StatusNameTooLong uint32 = 63
	StatusStale       uint32 = 70
	StatusBadHandle   uint32 = 10001
	StatusBadCookie   uint32 = 10003
	StatusNotSame     uint32 = 10027
)

// StatusError is a protocol status other than success.
type StatusError struct {
	Version string // protocol version, for example "4.0"
	Op      string // operation, for example "LOOKUP"
	Status  uint32
	Name    string // path component involved, if any

	// Entry is set on a refusal that came while entering the export: a
	// LOOKUP on the way to the export root (NFSv4), or the MOUNT call or the
	// first calls on the root handle (NFSv3). A server that checks the
	// client's source port answers these steps with a permission status, but
	// so does a server that checks the client's address, so Entry marks a
	// possible cause, not a certain one.
	Entry bool

	// Text is the symbolic status name when the backend knows it.
	Text string
}

// Error implements error.
func (e *StatusError) Error() string {
	s := e.Text
	if s == "" {
		s = fmt.Sprintf("status %d", e.Status)
	}
	msg := fmt.Sprintf("nfs %s %s: %s", e.Version, e.Op, s)
	if e.Name != "" {
		msg += fmt.Sprintf(" (%q)", e.Name)
	}
	return msg
}

// Is maps the status to the [io/fs] sentinel errors: NOENT and STALE to
// [fs.ErrNotExist], PERM and ACCESS to [fs.ErrPermission], INVAL, bad
// handle and name too long to [fs.ErrInvalid], and EXIST to [fs.ErrExist].
func (e *StatusError) Is(target error) bool {
	switch e.Status {
	case StatusNoEnt, StatusStale:
		return target == fs.ErrNotExist
	case StatusPerm, StatusAccess:
		return target == fs.ErrPermission
	case StatusInval, StatusBadHandle, StatusNameTooLong:
		return target == fs.ErrInvalid
	case StatusExist:
		return target == fs.ErrExist
	}
	return false
}
