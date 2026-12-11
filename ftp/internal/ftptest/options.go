package ftptest

import (
	"net/netip"
	"time"

	"github.com/BeatGlow/fs/internal/memnet"
)

// Default credentials for a server that names users.
const (
	DefaultUser     = "user"
	DefaultPassword = "pass"
)

// TLSMode says whether the server offers TLS.
type TLSMode int

// TLS modes.
const (
	TLSOff      TLSMode = iota // offers no TLS: AUTH is refused.
	TLSExplicit                // accepts AUTH TLS (RFC 4217).
	TLSImplicit                // starts TLS with the first byte.
)

// ListFormat is the format of LIST output.
type ListFormat int

// LIST formats.
const (
	// ListUnix is ls -l output.
	ListUnix ListFormat = iota

	// ListDOS is the DOS/IIS format.
	ListDOS

	// ListGarbage sends lines no parser understands, so clients fall back
	// to NLST.
	ListGarbage
)

// Fault is a reply the test wants instead of the normal one.
type Fault struct {
	// Reply is sent as is, with CRLF added per line. Empty sends nothing.
	Reply string

	// Hangup closes the control connection after Reply.
	Hangup bool
}

// Options configures a [Server]. The zero value is an anonymous server
// with every feature, plain text only.
type Options struct {
	// Users maps user names to passwords. Empty allows anonymous logins
	// only; non-empty allows only these users unless Anonymous is set.
	Users map[string]string

	// LoginOnUSER answers USER with 230 and logs in, without asking for a
	// password, as a server that trusts the client's address does.
	LoginOnUSER bool

	// Anonymous allows anonymous logins also when Users is set.
	Anonymous bool

	// TLS selects TLS support.
	TLS TLSMode

	// RequireTLS refuses USER before AUTH TLS and PROT C.
	RequireTLS bool

	// RequireReuse closes data connections whose TLS session does not
	// resume an earlier one, as vsftpd's require_ssl_reuse does.
	RequireReuse bool

	// NoFEAT answers FEAT with 502.
	NoFEAT bool

	// NoMLSD hides MLST from FEAT and refuses MLSD and MLST.
	NoMLSD bool

	// NoEPSV refuses EPSV.
	NoEPSV bool

	// NoREST refuses REST.
	NoREST bool

	// NoSIZE refuses SIZE and MDTM.
	NoSIZE bool

	// NoActive refuses PORT and EPRT.
	NoActive bool

	// BlockProtectedData makes passive data connections fail under PROT P,
	// like a firewall that opens passive ports by reading PASV replies and
	// can't once the control connection is encrypted.
	BlockProtectedData bool

	// BlockData is called for every passive data connection under PROT P,
	// after BlockProtectedData; when it returns true the connection fails
	// as with BlockProtectedData. A test uses it to break one transfer.
	BlockData func() bool

	// PASVAddr is the address reported in PASV replies. The zero value
	// reports 127.0.0.1.
	PASVAddr netip.Addr

	// ListFormat selects the LIST output.
	ListFormat ListFormat

	// ExtraList lines are added, as sent, to every MLSD and LIST listing.
	ExtraList []string

	// Links are symbolic links, from an absolute path to an absolute
	// target. Commands on a link or below it act on the target; the
	// link's directory lists it as a link.
	Links map[string]string

	// MultiLine sends multi-line replies for the greeting and for CWD.
	MultiLine bool

	// Delay120 sends "120" before the greeting.
	Delay120 bool

	// MaxConns refuses control connections beyond this number with 421.
	// Zero means no limit.
	MaxConns int

	// TruncateAfter makes RETR close the data connection after this many
	// bytes and reply 451. Zero means no truncation.
	TruncateAfter int64

	// NoFinalReply makes a truncated RETR send no reply at all.
	NoFinalReply bool

	// ChunkDelay is slept between chunks of data, to make transfers slow.
	ChunkDelay time.Duration

	// ChunkSize is the size of those chunks, for file data and for
	// listings. Zero means 16 KiB for file data, and no chunking, so no
	// delay, for listings. A one-byte chunk with a ChunkDelay below the
	// client's data timeout is a server that drips.
	ChunkSize int

	// SizeFactDelta is added to the size fact of every MLSD and MLST entry,
	// so that it is off by that much, which RFC 3659 §7.5.7 allows. SIZE
	// still answers with the real length.
	SizeFactDelta int64

	// ShortAfter makes RETR end the data connection after this many
	// bytes, as if the file were that long, and reply 226 as usual. Zero
	// means no cut.
	ShortAfter int64

	// Net serves the control and passive data connections in memory instead
	// of on 127.0.0.1, for a test inside a testing/synctest bubble. The
	// client must dial through [memnet.Network.DialContext]. Nil uses TCP.
	Net *memnet.Network

	// Fault is called for every command, login included; a non-nil result is
	// sent instead of the normal reply.
	Fault func(cmd, arg string) *Fault
}
