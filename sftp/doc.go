// Package sftp is a read-only file system on an SFTP server. It speaks
// protocol version 3 over an SSH connection made with golang.org/x/crypto/ssh,
// and implements the personal/fs interfaces ([pfs.FS], [pfs.File],
// [pfs.IdentityInfo]) on top of [io/fs].
//
// # Opening
//
// Import the package for its side effect and open a URL, or call [Dial]:
//
//	fsys, err := fs.Open(ctx, "sftp://alice@files.example.net/music",
//		fs.WithCredentials(provider))
//
// The URL is sftp://[user[:password]@]host[:port]/path. The path is the root
// of the file system and is resolved on the server with REALPATH. See [Dial]
// for the "~" form that names the login directory. Query parameters set the
// url-tagged fields of [Options]; [Option] values and the root options
// fs.WithCredentials and fs.WithLogger come after them.
//
// # Host keys
//
// By default the server's key must be listed in ~/.ssh/known_hosts
// ([HostKeyStrict]); an unknown or changed key fails with a [*HostKeyError]
// that carries the fingerprint. [HostKeyAcceptNew] records an unknown host
// on first use, in the first known_hosts file, and still rejects a changed
// key. Skipping the check is possible only from Go code
// ([WithInsecureHostKey]), never from a URL.
//
// # Authentication
//
// In order: keys of the ssh-agent at SSH_AUTH_SOCK, private key files
// ([WithKeyFiles]), the password, then keyboard-interactive answered with
// the password. Passwords and key passphrases come from the
// fs.CredentialsProvider when a method needs one, with the Password field
// carrying the passphrase of an encrypted key. A password in the URL is the
// static fallback when there is no provider. Secrets are never logged and
// never appear in errors.
//
// # Files and listings
//
// Directory listings use READDIR, which returns the attributes of every
// entry, so listing a directory and then reading the size and time of each
// entry costs no further request. A server that omits the attributes gets one
// LSTAT per entry.
//
// Protocol version 3 has no file identifier and no change number.
// [pfs.FileID] returns false. [pfs.Version] is a token built from the size,
// the modification time (whole seconds) and the permissions word; an edit
// that keeps the size and happens within the same second goes unnoticed.
// FileInfo.Sys returns an [*Attr] with the numeric owner and the raw
// attributes.
//
// Symbolic links are followed by the client, and may not lead out of the
// root; see [FS].
//
// # Reading
//
// ReadAt splits the range into requests of up to [Options.ReadSize] bytes
// and keeps up to [Options.MaxInFlight] of them outstanding, so the
// round-trip time is paid once per window instead of once per request. Read
// fetches a window of [Options.ReadAhead] bytes the same way and serves small
// reads from it. [File.PreferredReadSize] tells fs.NewReader how big a buffer
// to use with io.Copy.
//
// # Failures
//
// All methods return [*io/fs.PathError]. Server failures wrap an [*Error]
// that matches fs.ErrNotExist and fs.ErrPermission where it fits. When the
// connection dies, an operation dials again and repeats itself, within
// [Options.RetryTimeout]; an open file notices the new connection and opens
// itself again, failing with [ErrChanged] if the file is no longer the one
// that was opened. Each round of requests is bounded by
// [Options.CallTimeout], and [Options.KeepAlive] finds dead links early.
//
// # Logging
//
// Nothing is logged unless the caller passes fs.WithLogger. Debug records
// describe connects, reconnects and retries; a Warn record says that host key
// verification is off.
package sftp
