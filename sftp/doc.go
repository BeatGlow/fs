// Package sftp implements secure file transfers over SSH.
//
// It reads an SFTP server as a read-only file system, speaks SSH File Transfer
// Protocol version 3 over an SSH connection made with
// [golang.org/x/crypto/ssh], and implements the [github.com/BeatGlow/fs]
// interfaces ([github.com/BeatGlow/fs.FS], [github.com/BeatGlow/fs.File],
// [github.com/BeatGlow/fs.IdentityInfo]) on top of [io/fs].
//
// The root behaviour of every protocol is summarised in the README's Server
// roots section (https://github.com/BeatGlow/fs#server-roots).
//
// # Opening
//
// Import the package for its side effect and open a URL, or call [Dial]:
//
//	fsys, err := fs.Open(ctx, "sftp://alice@files.example.net/music",
//		fs.WithCredentials(provider))
//
// The URL is sftp://[user[:password]@]host[:port]/path. The path is the root of
// the file system and is resolved on the server with REALPATH. See [Dial] for
// the "~" form that names the login directory. Query parameters set the
// url-tagged fields of [Options]; [Option] values and the root options
// [github.com/BeatGlow/fs.WithCredentials] and
// [github.com/BeatGlow/fs.WithLogger] come after them.
//
// # Host keys
//
// By default the host key is checked against the known_hosts files and an
// unknown host is recorded on first use, as OpenSSH does with
// StrictHostKeyChecking=accept-new; a changed key fails with a
// [*HostKeyError] that carries the fingerprints and the known_hosts lines.
// New keys are recorded in ssh_known_hosts in
// [github.com/BeatGlow/fs.ConfigDir] (or the directory of
// [github.com/BeatGlow/fs.WithConfigDir]), or in the file that
// $SSH_KNOWN_HOSTS_FILE names; ~/.ssh/known_hosts is read but never written.
// An application that passes a credentials helper with a trust provider
// ([github.com/BeatGlow/fs.NewHelper] with a Trust function) decides about
// unknown and changed keys itself, and known_hosts stays the store.
// [HostKeyStrict] never asks, [HostKeyAcceptNew] ignores the application, and
// [WithTrust] hands every decision to a provider such as [KnownHosts], which
// also lists and removes entries for a settings screen. Fingerprints pinned
// with [github.com/BeatGlow/fs.TrustFingerprints] are accepted first. A file
// system pins the key accepted on the first connect: a reconnect that sees a
// different key fails with [ErrHostKey] without asking the trust provider or
// sending credentials. When the known_hosts files decide, a key they mark
// @revoked is refused, also when it was pinned or recorded earlier and on
// reconnect. The URL parameter hostkey takes only "default" or "strict", and
// no URL parameter names known_hosts, key files or an ssh-agent
// ([WithKnownHosts], [WithIdentity] and [WithAgent] are Go only). Recording keys without asking
// ([WithHostKeyPolicy] with [HostKeyAcceptNew]) and skipping the check
// ([WithInsecureHostKey]) are possible only from Go code, never from a URL.
//
// # Authentication
//
// Nothing local is used unless the caller asks. By default the client does
// not contact an ssh-agent and does not read any key file, not even
// ~/.ssh/id_ed25519; only the password and the credentials helper count. Public
// key authentication is opt-in from Go code, never from a URL:
//
//   - [WithAgent] offers the keys of the ssh-agent at $SSH_AUTH_SOCK, which is
//     read when [Dial] runs. [WithAgentSocket] names the socket instead.
//   - [WithIdentity] names one private key file; each call adds another.
//   - A [github.com/BeatGlow/fs.CredentialsProvider] that also implements
//     [github.com/BeatGlow/fs.KeyProvider] supplies keys. Passing the provider
//     is the request.
//
// An agent that was asked for but cannot be reached, and a key file that
// cannot be read, are skipped. The error names them if authentication then
// fails; the dial itself does not fail early.
//
// The order is: ssh-agent keys, keys from the credentials helper's
// KeyProvider, identity files, the password, then keyboard-interactive
// answered with the password. Passwords and key
// passphrases come from the [github.com/BeatGlow/fs.CredentialsProvider] when a
// method needs one; a passphrase is asked with the realm "key:<fingerprint>"
// and carried in the Password field. A password in the URL is the static
// fallback when the provider has none. Secrets are never logged and never
// appear in errors.
//
// A provider that also implements
// [github.com/BeatGlow/fs.CredentialObserver] is told once for each password
// or passphrase it supplied whether it worked: a password counts as rejected
// when the server asks again or refuses every method, and as accepted when
// the login succeeds; a passphrase counts as accepted when it decrypts the
// key. A password from the URL, a lost connection and a provider error are
// not reported.
//
// # Files and listings
//
// Directory listings use READDIR, which returns the attributes of every
// entry, so listing a directory and then reading the size and time of each
// entry costs no further request. A server that omits the attributes gets one
// LSTAT per entry.
//
// Protocol version 3 has no file identifier and no change number.
// [github.com/BeatGlow/fs.FileID] returns false.
// [github.com/BeatGlow/fs.Version] is a token built from the size, the
// modification time (whole seconds) and the permissions word; an edit that
// keeps the size and happens within the same second goes unnoticed.
// FileInfo.Sys returns an [*Attr] with the numeric owner and the raw
// attributes.
//
// Symbolic links are followed by the client, and may not lead out of the
// root; see [FS].
//
// # Reading
//
// ReadAt splits the range into requests of up to [Options.ReadSize] bytes and
// keeps up to [Options.MaxInFlight] of them outstanding, so the round-trip time
// is paid once per window instead of once per request. Read fetches a window of
// [Options.ReadAhead] bytes the same way and serves small reads from it.
// [File.PreferredReadSize] tells [github.com/BeatGlow/fs.NewReader] how big a
// buffer to use with [io.Copy].
//
// # Failures
//
// [ErrAuth] matches [github.com/BeatGlow/fs.ErrAuth] and [ErrHostKey]
// matches [github.com/BeatGlow/fs.ErrUntrusted], so
// [github.com/BeatGlow/fs.Classify] reports a refused login as an
// authentication failure and a rejected host key as a trust failure.
//
// All methods return [*io/fs.PathError]. Server failures wrap an [*Error] that
// matches [io/fs.ErrNotExist] and [io/fs.ErrPermission] where it fits. When the
// connection dies, an operation dials again and repeats itself, within
// [Options.RetryTimeout]; an open file notices the new connection and opens
// itself again, failing with [ErrChanged] if the file is no longer the one that
// was opened. Each round of requests is bounded by [Options.CallTimeout], and
// [Options.KeepAlive] finds dead links early.
//
// # State
//
// [github.com/BeatGlow/fs.WithStateFunc] reports the connection state: connecting
// and connected while opening, reconnecting and connected again when a lost
// connection is redialed, and unreachable, auth-required or trust-required when
// opening or redialing fails. [FS.Ping] makes one round trip to check the
// connection, and closed ends the sequence.
//
// # Logging
//
// Nothing is logged unless the caller passes
// [github.com/BeatGlow/fs.WithLogger]. Debug records describe connects,
// reconnects and retries; a Warn record says that host key verification is off.
package sftp
