package sftp

import (
	"context"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/session"
)

// AcceptNew is a [github.com/BeatGlow/fs.TrustProvider] that accepts the key of
// an unknown host and declines a changed key, like OpenSSH with
// StrictHostKeyChecking=accept-new. Use it as the ask of [KnownHosts].
var AcceptNew fs.TrustProvider = fs.TrustFunc(func(_ context.Context, req fs.TrustRequest) (bool, error) {
	return !req.Changed, nil
})

// KnownHosts returns a [github.com/BeatGlow/fs.ManagedTrustProvider] over the
// OpenSSH known_hosts file at path; a leading "~/" means the home directory.
//
// Trust accepts a key that the file lists for the host, without asking. For
// an unknown host it calls ask with Changed false and, if ask accepts,
// appends a hashed line for the host ("[host]:port" for a port other than
// 22). For a host whose listed keys do not include the offered one it calls
// ask with Changed true, and only if ask accepts does it replace the lines
// of that host. A nil ask declines both. Declining gives a [*HostKeyError].
// A missing file is created with mode 0600, and its directory with 0700.
// A host is looked up as the URL spells it, in ASCII lowercase, and with or
// without one trailing dot; new entries are recorded lowercased without the
// dot. Access is serialized and the file is read again on every call, so
// edits by other processes (ssh-keygen -R, an editor) are seen.
//
// TrustEntries lists one entry per key line. The Host is the first host
// pattern of the line, or "" when the line is hashed. Lines marked @revoked
// or @cert-authority are listed read-only: their ID starts with "R" and
// RemoveTrust refuses them with an error that matches fs.ErrPermission.
// RemoveTrust rewrites the file through a temporary file and a rename and
// keeps every other line, comments included. Only exact host entries are
// matched when replacing a changed key; wildcard patterns are left alone.
//
// Pass the result to [WithTrust] to use it for a connection while keeping a
// handle for a settings screen.
func KnownHosts(path string, ask fs.TrustProvider) fs.ManagedTrustProvider {
	return session.NewKnownHosts([]string{path}, ask)
}
