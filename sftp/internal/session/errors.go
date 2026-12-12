package session

import (
	"errors"
	"fmt"
	"strings"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/errx"
)

var (
	// ErrClosed is returned after [Session.Close].
	ErrClosed = errors.New("sftp session: closed")

	// ErrHostKey is matched by every [*HostKeyError]. It also matches
	// [fs.ErrUntrusted].
	ErrHostKey = errx.New("sftp: host key rejected", fs.ErrUntrusted)

	// ErrAuth means the server did not accept any authentication method. It
	// also matches [fs.ErrAuth].
	ErrAuth = errx.New("sftp: authentication failed", fs.ErrAuth)
)

// HostKeyError reports a host key that the policy did not accept.
type HostKeyError struct {
	// Host is the address the connection went to, host:port.
	Host string

	// KeyType is the algorithm of the offered key, such as "ssh-ed25519".
	KeyType string

	// Fingerprint is the SHA256 fingerprint of the offered key, in the form
	// "SHA256:...".
	Fingerprint string

	// Changed is true when the known_hosts files list other keys for the
	// host, which can mean an attack. False means the host is unknown.
	Changed bool

	// Known holds the fingerprints of the keys the files list for the host
	// when Changed is true.
	Known []string

	// Lines names the known_hosts lines ("file:line") that list those keys.
	Lines []string

	// Revoked is true when the offered key is marked revoked.
	Revoked bool
}

// Error implements error.
func (e *HostKeyError) Error() string {
	switch {
	case e.Revoked:
		return fmt.Sprintf("sftp: host key for %s is revoked (%s %s)", e.Host, e.KeyType, e.Fingerprint)
	case e.Changed:
		return fmt.Sprintf("sftp: host key for %s changed: offered %s %s, known %s (%s); this can mean an attack",
			e.Host, e.KeyType, e.Fingerprint, strings.Join(e.Known, ", "), strings.Join(e.Lines, ", "))
	}
	return fmt.Sprintf("sftp: host key for %s was not accepted (offered %s %s)", e.Host, e.KeyType, e.Fingerprint)
}

// Unwrap returns [ErrHostKey].
func (e *HostKeyError) Unwrap() error { return ErrHostKey }
