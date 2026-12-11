package sftptest

import (
	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// Default credentials, used when [Options] names no user and no key.
const (
	DefaultUser     = "user"
	DefaultPassword = "pass"
)

// Options configures a [Server] or [Backend]. The zero value is a server
// that accepts [DefaultUser] with [DefaultPassword] and speaks SFTP version 3
// with limits@openssh.com.
type Options struct {
	// Users maps user names to passwords for password authentication.
	// If it and AuthorizedKeys are both empty, [DefaultUser] is accepted.
	Users map[string]string

	// AuthorizedKeys lists public keys accepted for any user.
	AuthorizedKeys []ssh.PublicKey

	// HostKey overrides the generated ed25519 host key.
	HostKey ssh.Signer

	// Version is the version number sent in VERSION. Zero means 3.
	Version uint32

	// NoLimits leaves limits@openssh.com out of VERSION and rejects the
	// request as unsupported.
	NoLimits bool

	// Limits is the reply to limits@openssh.com. Nil selects the defaults:
	// the wire package's default packet and read sizes, no handle limit.
	Limits *wire.ServerLimits

	// Extensions are extra name and data pairs announced in VERSION.
	Extensions []wire.Extension

	// MaxRead caps the data of a DATA reply, in bytes, whatever the client
	// asks. Zero uses Limits.MaxRead.
	MaxRead int

	// MaxHandles is the number of handles the server allows open at once;
	// beyond it OPEN and OPENDIR fail. Zero means unlimited.
	MaxHandles int

	// DirPage is the number of entries in each NAME reply to READDIR.
	// Default 64.
	DirPage int

	// NoAttrs leaves attributes empty in NAME entries, as some servers do.
	NoAttrs bool

	// NoDots leaves "." and ".." out of directory listings. By default they
	// are included, as real servers do.
	NoDots bool

	// Serial handles one request at a time, in order. By default requests
	// run concurrently and replies can overtake each other. Do not combine
	// it with a [Fault] that hangs: the server then stops reading and does
	// not notice the peer closing.
	Serial bool

	// Workers bounds concurrently handled requests. Default 64.
	Workers int
}

func (o *Options) version() uint32 {
	if o.Version == 0 {
		return wire.Version
	}
	return o.Version
}

func (o *Options) limits() wire.ServerLimits {
	if o.Limits != nil {
		return *o.Limits
	}
	return wire.ServerLimits{
		MaxPacket: wire.DefaultMaxPacket,
		MaxRead:   wire.DefaultMaxRead,
		MaxWrite:  wire.DefaultMaxRead,
	}
}

func (o *Options) maxRead() int {
	if o.MaxRead > 0 {
		return o.MaxRead
	}
	if o.NoLimits {
		return 32768
	}
	if l := o.limits(); l.MaxRead > 0 && l.MaxRead < 1<<30 {
		return int(l.MaxRead)
	}
	return wire.DefaultMaxRead
}

func (o *Options) dirPage() int {
	if o.DirPage > 0 {
		return o.DirPage
	}
	return 64
}

func (o *Options) workers() int {
	if o.Serial {
		return 1
	}
	if o.Workers > 0 {
		return o.Workers
	}
	return 64
}
