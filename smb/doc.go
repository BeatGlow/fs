// Package smb implements a Windows file share client.
//
// It speaks Server Message Block 2 and 3 and reads a share as a read-only file
// system, registered for smb:// URLs:
//
//	smb://[[DOMAIN;]user[:password]@]host[:port][/share[/path]][?param=value...]
//
// The root behaviour of every protocol is summarised in the README's Server
// roots section (https://github.com/BeatGlow/fs#server-roots).
//
// [Dial] and [io/fs] operations work as for the other file systems of this
// module: listings carry full file information, a stat costs one round
// trip at any depth, and symbolic links are followed as long as they stay
// in the file system root (see "Symbolic links" below).
//
// # Logging in
//
// Without a user name in the URL the client tries an anonymous login first,
// which sends no secret. An anonymous session is unsigned, so a spoofed server
// (one that answered mDNS or DNS for the name first) can accept it and serve
// tampered files, and the client cannot tell. The client therefore refuses
// every unsigned session by default: guest and anonymous sessions, and any
// session a server maps a user to without a signing key. An anonymous login
// that succeeds counts as refused. The client then asks the credentials
// provider from [github.com/BeatGlow/fs.WithCredentials], at most three times,
// and without a provider fails with [ErrUnsigned], which matches [ErrAuth]. For
// a server that only offers guest access, set [Options].AllowUnsigned
// (?unsigned=true, [WithAllowUnsigned]); the user "guest" with an empty
// password, which asks for the server's guest account, needs it too, and so
// does any login with an empty password, since its keys derive from values on
// the wire and prove nothing (such a login also fails under [EncryptOn]). With
// it, anonymous access works as before: when the server refuses, or answers
// that a share does not exist (some NAS servers do that for users who may not
// enter it), the provider is asked. With a user name in the URL the provider is
// asked straight away. A password in the URL is used only without a provider
// and logs a warning. The credentials that worked are kept in memory for the
// life of the [FS]. [Options].RequireSigning (?sign=true) additionally
// announces that the client requires signing; it contradicts AllowUnsigned.
//
// A user login that the server answers with a guest session fails for
// good with an error that matches [ErrAuth] but does not say the password
// was wrong. The guest flag of an unsigned answer can be forged, so the
// provider is not asked again after it.
//
// [ErrAuth] matches [github.com/BeatGlow/fs.ErrAuth], [ErrServerChanged]
// matches [github.com/BeatGlow/fs.ErrServerChanged], and [ErrConnLost] is
// reported by [github.com/BeatGlow/fs.Classify] as unreachable. A provider
// that implements [github.com/BeatGlow/fs.CredentialObserver] is told once
// for each answer it gave whether the server accepted it (the session setup
// worked) or refused it as a logon failure. It hears nothing about a
// password from the URL, an answer the client never sent, or a login that
// failed for another reason such as a lost connection.
//
// The credentials provider runs inside the login, so it shares the
// [Options].DialTimeout budget (?dialtimeout=, default 15s) with the TCP
// connect and the protocol exchanges, and the connection is dropped when
// that runs out. A provider that prompts a person needs a longer
// DialTimeout. In host mode the prompt for a share also holds back other
// shares that wait for the same login.
//
// The client logs in with NTLMv2 inside SPNEGO. User sessions are always
// signed (HMAC-SHA256, AES-CMAC or AES-GMAC, by dialect), and a response
// with a bad signature closes the connection. On 3.0 and 3.0.2 the client
// checks the negotiation afterwards (FSCTL_VALIDATE_NEGOTIATE_INFO); on
// 3.1.1 the preauthentication hash covers it. Guest and anonymous sessions
// cannot be signed: they need [Options].AllowUnsigned, and the client
// logs a warning for them. A user login that the server turns into a
// guest session fails, since that session would belong to someone else and
// be unsigned.
//
// # Hostile networks
//
// On a network where others can spoof names or addresses (ARP, DNS, mDNS),
// a user login can still reach the wrong machine. The NTLMv2 response that
// the client sends to a spoofed host can be cracked offline to recover the
// password, or relayed to the real server, which then signs in as the
// user for the attacker. The client cannot prevent a relay: it cannot
// tell the machine on the other end from the one it meant. What it does is
// hand the provider the address it is connected to
// ([github.com/BeatGlow/fs.CredentialRequest].Addr), so a provider can
// refuse credentials for an address it does not know. The real defence is
// on the server: require signing (Samba: "server signing = mandatory"),
// offer SMB 3.1.1, which authenticates the negotiation, and turn on
// encryption, which also protects the data.
//
// # Encryption
//
// On SMB 3.0 and later, user sessions get encryption keys, and by default
// the client encrypts every request with them ([EncryptAuto]). It uses the
// cipher the connection negotiated: AES-128-CCM on 3.0 and 3.0.2, and on
// 3.1.1 AES-128-GCM, AES-128-CCM, AES-256-GCM or AES-256-CCM, in that
// order of preference. Responses to encrypted requests must come back
// encrypted, and any that fail to decrypt close the connection. Encrypted
// messages are not signed as well; encryption authenticates them.
//
// Guest and anonymous sessions have no keys, and neither do SMB 2.x
// connections, so they stay in the clear. ?encrypt=on ([EncryptOn])
// refuses them instead: an anonymous login then counts as refused, so the
// client moves on to the credentials provider, and a connection that
// cannot be encrypted at all fails. A login with an empty password is
// encrypted when it can be, but anyone on the network can compute its
// keys, so ?encrypt=on refuses it too, and asks the credentials provider
// again when there is one. ?encrypt=off ([EncryptOff]) encrypts only what
// the server demands, a session or share it marks as encrypted.
//
// Because SMB 2.x cannot encrypt, the client offers only SMB 3.0, 3.0.2 and
// 3.1.1 by default, and a server that implements nothing newer than 2.1 is
// refused. ?vers=all ([WithDialects]) offers every dialect this release
// implements, 2.x included, and so does listing a 2.x version. When a 2.x
// dialect is negotiated, the client logs one warning per [FS], since signing
// is then the only protection.
//
// # Reading
//
// One connection carries every request of an FS, up to
// [Options].MaxInFlight at once (?maxinflight=, default 32). On servers
// with multi-credit support (SMB 2.1 or later with the LARGE_MTU
// capability) a READ asks for up to [Options].ReadSize bytes (?rsize=, default
// 1 MiB, never above the server's MaxReadSize); otherwise 64 KiB. ReadAt
// splits a larger range into READs and keeps them in flight together.
// Read serves small reads from a read-ahead buffer ([Options].ReadAhead,
// ?readahead=, default 1 MiB) that is filled by one such ReadAt.
// [Options].MaxOpenFiles (?maxopen=, default 64) bounds the files open
// at once; Open waits for one to close.
//
// Each response must arrive within [Options].CallTimeout (?timeout=,
// default 30s). A server that answers STATUS_PENDING gets eight times as
// long. A request that times out, or whose context ends, is cancelled on
// the server with SMB2 CANCEL, and the call returns at once.
//
// # Browsing a server
//
// A URL without a share (smb://host/, as package discover finds servers)
// opens the whole server. Its root lists the disk shares as directories,
// and each entry's Info().Sys() is a [*Share] with the server's remark.
// Shares whose names end in "$" and administrative shares are left out
// unless [Options].HiddenShares is set (?hidden=true). That only filters
// the listing and is no access control: a hidden share named in a path
// opens like any other. The share list
// must arrive within CallTimeout in all, even from a server that reports
// it as pending. Paths below the
// root start with a share name, and each share is connected when a path
// first uses it. At most 64 shares stay connected; a new one disconnects
// the least recently used share that has no open files, and fails when
// every share is in use.
//
// The list comes from the server service (MS-SRVS NetrShareEnum over
// DCE/RPC on the srvsvc pipe of IPC$). Opening that pipe needs write
// access to the pipe, the one open with write access the client sends;
// a check under every request allows it for srvsvc on IPC$ only. A
// server without the service gives an error matching
// [errors.ErrUnsupported] for the root listing, while shares named in a
// path still open. With a share in the URL, IPC$ is never used.
//
// The login follows the rules above with IPC$ in place of the share.
// When a share or the list refuses an anonymous or guest session, the
// client asks the credentials provider and logs in again; shares
// connected after that use the new session.
//
// # Lost connections
//
// When the connection drops, or the server reports that the session or
// share connection is gone (it restarted, or expired the session), the
// next operation dials again, logs in with the credentials that worked
// before without asking the provider again, and runs once more. With the
// default dialer a redial goes to the IP address the first dial reached,
// so a spoofed name lookup cannot redirect it. That does not stop ARP
// spoofing, and the server GUID the client compares is not authenticated
// either, so a spoofer can copy it. What the checks stop is narrower.
// Once any session of the FS was signed, every later one must be: a
// server whose GUID or dialect differ fails the call with
// [ErrServerChanged] before any login is sent, and so does a relogin that
// gives an unsigned session. Only an FS that was never signed (it was
// opened with [Options].AllowUnsigned) logs in anonymously to a changed
// server, with a warning, and never sends saved credentials there. Open
// the FS again after [ErrServerChanged].
//
// A spoofer that copies the GUID and keeps dropping the connection
// could harvest an NTLMv2 response per reconnect. So a reconnect that
// loses the connection after sending the response is not tried again, and
// at most three reconnects per FS send the saved credentials in any ten
// minutes; beyond that the call fails with [ErrAuth] and the FS must be
// opened again. Redials
// back off from 100ms to 2s and give up after [Options].RetryTimeout
// (?retrytimeout=, default 1m; negative turns reconnecting off). Two calls
// in a row that time out drop the connection, so the next call dials
// afresh. A server that breaks the protocol, a bad signature for one, is
// not retried.
//
// An idle connection sends SMB2 ECHO every [Options].KeepAlive
// (?keepalive=, default 30s; negative turns it off), so a dead server is
// noticed before the next read waits on it. Any response from the server
// counts, so a long read sends no ECHO.
//
// With [github.com/BeatGlow/fs.WithStateFunc] the FS reports when it is
// connecting, connected, reconnecting, unreachable or closed, and when a
// login or reconnect needs other credentials. [FS.Ping] sends one ECHO to
// check the server, reconnecting first if the connection is gone.
//
// The client asks for no durable handles, so an open [File] loses its
// server handle with the connection. Its next read opens the file again
// by path and compares the file id, size, last write time and change
// time with what Open saw. If any differ, the read fails with
// [ErrChanged] (matching [github.com/BeatGlow/fs.ErrChanged]) rather than
// mixing two versions of the file. Read offsets carry over.
//
// A listing holds at most [Options].MaxEntries entries (?maxentries=,
// default 100000), counting the entries the client skips ("." and "..",
// names it cannot use), and at most 16 MiB of names plus a fixed overhead
// per entry. A longer one fails with an error matching [io/fs.ErrInvalid],
// and so does a server that keeps answering with pages that hold no usable
// entry.
//
// # Watching
//
// [FS.Watch] reports changes below a directory with SMB2 CHANGE_NOTIFY on
// the whole subtree, and the [FS] a [FS.Sub] returns does too (see
// [github.com/BeatGlow/fs.Watch]). The server tells of names being
// created, removed, renamed, and of files whose size, last write time or
// creation time changed. A rename inside the watched tree is one
// [github.com/BeatGlow/fs.ChangeRenamed]. A name that moves out of the
// tree counts as removed, and one that moves in as created. Names the
// client cannot use (a colon, "..", an absolute form) are dropped.
// Attribute changes are not requested.
//
// When more changes happen between two requests than the server's buffer
// holds, it names none of them, and the watch yields
// [github.com/BeatGlow/fs.ChangeRescan] for the watched directory. The
// next request goes out before the changes of the last response are
// yielded. After a lost connection the watch dials again, opens the
// directory and sends a new request, then yields a rescan, because changes
// in between were missed. If that fails, the watch yields the error and
// ends.
//
// A watch holds one open-file slot ([Options].MaxOpenFiles) and one server
// handle. The pending request does not time out, since the server answers
// when something changes; the keepalive finds a dead server. When the
// context ends or the caller leaves the loop, the client sends SMB2
// CANCEL for the request and closes the handle. A server without
// CHANGE_NOTIFY gives an error matching [errors.ErrUnsupported].
//
// # Symbolic links
//
// The server reports a symbolic link in a path, and the client follows it
// itself, at most 40 links per path. A link must stay in the file system
// root: the path of the URL, or the directory given to [FS.Sub]. A link
// under smb://nas/share/music to ../private/x is refused, even though
// private is in the same share. Absolute links, links out of the share and
// targets that a caller could not open either (a colon naming a data
// stream, NUL, wildcards) are refused too. Each of these fails with an
// error matching [io/fs.ErrInvalid]. A link in the root path itself is
// followed within the share, and the root moves to where it leads.
//
// # Not supported
//
// DFS referrals and Kerberos are not supported: a path that crosses a DFS
// link fails with an error matching [errors.ErrUnsupported].
//
// The client is a clean-room implementation: see the SMB paragraph in
// AGENTS.md for the references it may be written from.
package smb
