// Package ftp implements a File Transfer Protocol client.
//
// It reads an FTP or FTPS server as a read-only file system, implements the
// [github.com/BeatGlow/fs] interfaces ([github.com/BeatGlow/fs.FS],
// [github.com/BeatGlow/fs.File], [github.com/BeatGlow/fs.IdentityInfo]) on top
// of [io/fs], and registers the kinds "ftp" and "ftps".
//
// The root behaviour of every protocol is summarised in the README's Server
// roots section (https://github.com/BeatGlow/fs#server-roots).
//
// # Opening
//
// Import the package for its side effect and open a URL, or call [Dial]:
//
//	fsys, err := fs.Open(ctx, "ftp://nas.local/music")
//	fsys, err := fs.Open(ctx, "ftp://alice@nas.local/music?tls=explicit",
//		fs.WithCredentials(provider))
//
// Without a user the login is anonymous. Query parameters set the url-tagged
// fields of [Options]; [Option] values and the root options
// [github.com/BeatGlow/fs.WithCredentials],
// [github.com/BeatGlow/fs.WithLogger], [github.com/BeatGlow/fs.WithRootCAs] and
// [github.com/BeatGlow/fs.TrustFingerprints] come after them. See [Dial] for
// the path forms.
//
// # TLS
//
// ftp:// upgrades with AUTH TLS (RFC 4217) when the server lists it, and
// otherwise stays in plain text; tls=explicit makes TLS mandatory, and tls=none
// turns it off. A login with a password needs TLS and otherwise fails with
// [ErrPlainLogin] before USER is sent (FEAT, AUTH and HOST may have been), so
// that an attacker who strips AUTH TLS learns no user name or password;
// tls=none is the opt-in to a plain-text password. When the upgrade fails on an
// anonymous login, the file system warns and goes on in plain text: public
// mirrors with a certificate for another name, or a firewall that blocks TLS
// data connections, are common. Once TLS has worked on a file system, later
// connections must use it, so a mirror whose nodes differ in TLS support fails
// on the nodes without it. requiretls forbids the anonymous fallback too. The
// user names "anonymous" and "ftp", in any letter case, are anonymous logins: a
// password given with them is ignored. The ftps scheme is implicit TLS on port
// 990. TLS 1.2 is the minimum (RFC 8996), certificates are verified against the
// system roots or [github.com/BeatGlow/fs.WithRootCAs], with
// [github.com/BeatGlow/fs.TrustFingerprints] pins and the credentials helper's
// trust provider for certificates that fail, as in the http and webdav
// packages. Data connections use TLS too (PROT P) and resume the control
// connection's TLS session, which many servers insist on. A server that refuses
// the resumed session on TLS 1.3 may work with tlsmax=1.2. A password login
// over plain text under tls=none logs a warning.
//
// # Data connections
//
// Data connections are passive: EPSV, and PASV when EPSV fails. Whatever
// address a PASV reply names, the data connection goes to the server's
// address, which fixes servers behind NAT and stops a server from aiming
// the client at another host (RFC 2577); see [PassiveAddressPolicy] for the
// alternative. Active mode (active, with PORT or EPRT) is there for
// networks where passive mode fails. The client then listens on a port from
// [Options.Ports] (ports=50000-50100), which a firewall can open, and accepts
// only a connection from the server's address.
//
// # Listings
//
// Listings use MLSD (RFC 3659) when the server has it: sizes, UTC modification
// times, the unique fact as [github.com/BeatGlow/fs.FileID] and the permission
// facts. Without it, LIST output in the Unix ls -l and DOS/IIS forms is parsed
// as a best effort: times have an unknown zone (read as UTC) and often no year
// or seconds, there is no file ID, and [Attr.Approx] is set. Lines in neither
// form fall back to NLST names. Stat uses MLST, or the entry from a listing of
// the parent made within the last few seconds, or CWD, SIZE and MDTM.
// [github.com/BeatGlow/fs.Version] is built from the size and the time as the
// server wrote it. Names that are not valid UTF-8 are left out, and so are
// listing lines longer than 8 KiB.
//
// MLSD, MLST, EPSV, SIZE, MDTM, REST and OPTS UTF8 are tried whether or
// not FEAT lists them, since some servers have commands they don't list
// or don't answer FEAT at all. A server that refuses one with 500, 502 or
// 504 is not asked again by any of the file system's connections.
//
// # Reading
//
// FTP has no random access. A read at an offset is REST and RETR on a new
// data connection, and the transfer then runs to the end of the file. A
// [File] keeps its transfer open between reads, so a sequential read costs
// one transfer; a forward jump of up to [Options.SkipThreshold] bytes is
// read through, and other jumps start a new transfer, which takes several
// round trips. Files of up to [Options.SmallFile] bytes are read whole once
// and served from memory, which suits tag readers that look at both ends of
// a file. Seeking players are better served by SFTP, NFS or SMB.
//
// # Connections
//
// FTP runs one command at a time per control connection, so the file
// system holds a pool of up to [Options.MaxConns] logins. An open transfer
// holds one connection until the file is read to the end, closed, or left
// unread for [Options.StreamIdle]. When the server refuses a login for
// having too many, the pool shrinks to what the server allows. Idle
// connections are tested with NOOP before reuse and closed after
// [Options.MaxIdle].
//
// At most [Options.MaxOpenFiles] regular files are open at once; [FS.Open]
// waits for a slot until its context ends, and the file's Close frees it.
//
// # Failures
//
// All methods return [*io/fs.PathError]. Server replies are wrapped in an
// [*Error], which matches [io/fs.ErrNotExist], [io/fs.ErrPermission] and
// [errors.ErrUnsupported] where the reply code says so. 550 serves for both a
// missing file and a forbidden one; the reply text decides. [ErrAuth] matches
// [github.com/BeatGlow/fs.ErrAuth]; a failed TLS handshake caused by the
// server's certificate also matches [github.com/BeatGlow/fs.ErrUntrusted], and
// a lost control connection is classed as unreachable by
// [github.com/BeatGlow/fs.Classify]. A credentials helper that implements
// [github.com/BeatGlow/fs.CredentialObserver] hears whether the server accepted
// or refused each password it gave. Listings, stats and
// the start of a read run again on a fresh connection after a lost connection
// or a transient reply (421, 425, 426, 450, 451), within
// [Options.RetryTimeout]. Every command is bounded by [Options.CallTimeout] and
// every data read by [Options.DataTimeout], and a cancelled context stops a
// transfer at once. A server that sends a byte per read would still hold a call
// for days, so a whole directory read is bounded by [Options.ListTimeout]. A
// read that fills a buffer or a file (ReadFile, a small file loaded into
// memory, ReadAt, and the skip over a gap) must keep up with a floor of 4
// KiB/s: it fails with a deadline error once it has run longer than CallTimeout
// plus the bytes received so far at that rate, and so overruns by at most one
// DataTimeout. A sequential Read of an open file is held to the same rate over
// the life of the stream, but the time it may run ahead of that rate is capped
// at CallTimeout (at least a second), so a server that sends fast and then
// slows down is cut soon after, and time the caller spends between reads does
// not count. A server that limits a connection to less than 4 KiB/s therefore
// fails with a deadline error. A transfer cut short fails with
// [ErrTruncated]. So does one that ends before the size the server gave for the
// file, though the server said 226; one that runs past that size fails with
// [github.com/BeatGlow/fs.ErrChanged]. A SIZE reply is exact. The size fact of
// MLSD and MLST may be approximate (RFC 3659 §7.5.7), and so may a size read
// from a LIST line, so when a transfer ends at another length the client asks
// SIZE. If SIZE matches the bytes received, the transfer is whole; if it names
// another length, the transfer was cut short or the file changed. When the
// server has no SIZE or refuses it, the data is accepted. A SIZE that fails on
// I/O after a mismatch gives [ErrTruncated]. A file of unknown size is not
// checked.
//
// # State
//
// [github.com/BeatGlow/fs.WithStateFunc] reports the connection state:
// connecting and connected while opening, reconnecting and connected again
// when a lost control connection is replaced, and unreachable, auth-required
// or trust-required when opening or replacing it fails. The pool opening
// another connection for concurrent calls reports nothing. [FS.Ping] sends
// one NOOP to check the connection, and closed ends the sequence.
//
// # Logging
//
// Nothing is logged unless the caller passes
// [github.com/BeatGlow/fs.WithLogger]. Debug records describe commands (never
// their arguments for PASS), retries and parser fallbacks; a Warn record says
// that a password went over plain text.
package ftp
