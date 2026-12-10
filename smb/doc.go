// Package smb is a read-only file system on an SMB 2 or 3 server,
// registered for smb:// URLs:
//
//	smb://[[DOMAIN;]user[:password]@]host[:port]/share[/path][?param=value...]
//
// [Dial] and [io/fs] operations work as for the other file systems of this
// module: listings carry full file information, a stat costs one round
// trip at any depth, and symbolic links inside the share are followed.
//
// # Logging in
//
// Without a user name in the URL the client tries an anonymous login
// first, so no password goes to a server that does not ask for one. When
// the server refuses, it asks the credentials provider from
// fs.WithCredentials, at most three times. Some NAS servers answer that a
// share does not exist when the user may not enter it, so for an
// anonymous login that answer also leads to the provider. With a user
// name in the URL the provider is asked straight away. A password in the
// URL is used only without a provider and logs a warning. The user
// "guest" with an empty password asks for the server's guest account.
// The credentials that worked are kept in memory for the life of the FS.
//
// The client logs in with NTLMv2 inside SPNEGO. User sessions are always
// signed (HMAC-SHA256, AES-CMAC or AES-GMAC, by dialect), and a response
// with a bad signature closes the connection. On 3.0 and 3.0.2 the client
// checks the negotiation afterwards (FSCTL_VALIDATE_NEGOTIATE_INFO); on
// 3.1.1 the preauthentication hash covers it. Guest and anonymous sessions
// cannot be signed: the client logs a warning, and [Options].RequireSigning
// refuses them. A user login that the server turns into a guest session
// fails, since that session would belong to someone else and be unsigned.
//
// # Encryption
//
// On SMB 3.0 and later, user sessions get encryption keys. The client
// encrypts every request of a session the server marks as encrypted, and
// every request on a share that asks for it, with the cipher the
// connection negotiated: AES-128-CCM on 3.0 and 3.0.2, and on 3.1.1
// AES-128-GCM, AES-128-CCM, AES-256-GCM or AES-256-CCM, in that order of
// preference. Responses to encrypted requests must come back encrypted,
// and any that fail to decrypt close the connection. Encrypted messages
// are not signed as well; encryption authenticates them.
//
// Guest and anonymous sessions have no keys, so they stay in the clear
// even on a server that encrypts its user sessions. With
// [Options].RequireEncryption (?encrypt=true) the client encrypts every
// request. An anonymous login then counts as refused, so the client moves
// on to the credentials provider, and a connection that cannot be
// encrypted at all (SMB 2.x, or no cipher in common) fails.
//
// Share listing (smb://host/) and reconnects come later.
//
// The client is a clean-room implementation: see the SMB paragraph in
// AGENTS.md for the references it may be written from.
package smb
