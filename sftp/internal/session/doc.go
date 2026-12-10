// Package session builds the SSH connection under an SFTP client: it dials,
// checks the host key, authenticates, opens the "sftp" subsystem, runs the
// SFTP handshake and keeps the connection alive.
//
// # Connections and generations
//
// A [Session] holds at most one live [Conn], made of one
// golang.org/x/crypto/ssh connection with one subsystem channel and the
// [client.Client] on it. [Session.Conn] returns the live Conn; when the
// connection has died it dials again, with backoff, for up to
// [Config.RetryTimeout]. Every Conn has a generation number that grows with
// each connection. Server handles belong to one connection, so a caller that
// keeps a handle also keeps the generation and opens the file again when the
// generation has changed.
//
// The first connection, made by [Dial], is a single attempt. Only later
// reconnects retry, and only for failures that can pass: a refused TCP
// connection, a timeout, a reset. A rejected host key, failed authentication
// or an unsupported protocol version end the retries at once.
//
// # Host keys
//
// [HostKeyStrict] (the default) accepts a key only when a known_hosts file
// lists it for the host. [HostKeyAcceptNew] also accepts a host that no file
// mentions and appends its key to the first known_hosts file, creating the
// file and its directory if needed; a host whose listed keys do not include
// the offered key is still rejected. [HostKeyInsecure] checks nothing and
// logs a warning. [Config.HostKeyCallback] replaces all three. A rejected key
// gives a [*HostKeyError] with the offered fingerprint.
//
// To avoid a false mismatch when a known_hosts file holds only an RSA key
// and the server also offers ed25519, the client asks for the host key
// algorithms of the keys the file lists for the host. SHA-1 "ssh-rsa"
// signatures are never offered.
//
// # Authentication
//
// Methods are tried in this order: ssh-agent keys, private key files,
// password, keyboard-interactive (answering every non-echo prompt with the
// password). Secrets come from [Config.Creds], called when a method needs one
// and counting attempts, or from [Config.Password] as a single static
// answer. A passphrase for an encrypted key file is asked from the provider
// in the Password field, with the realm "key:<path>". Nothing in this package
// writes a secret to a log or an error.
package session
