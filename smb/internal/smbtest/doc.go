// Package smbtest implements an in-process SMB server for tests.
//
// It is written from the specifications independently of the client and speaks
// SMB2 and SMB3. It serves the [io/fs.FS] values in [Options.Shares] read-only
// over real TCP on 127.0.0.1, logs every request (see [Server.Requests]) and
// can inject faults.
//
// The server implements the parts of [MS-SMB2] 3.3.5 that a read-only
// client needs:
//
//   - NEGOTIATE for dialects 2.0.2 to 3.1.1.
//   - SESSION_SETUP with SPNEGO ([MS-SPNG], RFC 4178) and NTLM ([MS-NLMP]):
//     anonymous logons, NTLMv2 logons of [Options.Users] (with the
//     AUTHENTICATE_MESSAGE MIC, key exchange and the SPNEGO mechListMIC
//     checked) and, with [Options.MapToGuest], guest logons of unknown
//     users. Other attempts fail with STATUS_LOGON_FAILURE.
//   - Signing for user sessions ([MS-SMB2] 3.1.4.1, 3.3.4.1.1, 3.3.5.2.4):
//     HMAC-SHA256 on 2.0.2 and 2.1, AES-CMAC on 3.0 and 3.0.2, and the
//     negotiated algorithm on 3.1.1, with keys from the 3.1.4.2 KDF and,
//     on 3.1.1, the session's preauthentication hash. The final
//     SESSION_SETUP response of a user session is signed, as is every
//     response to a correctly signed request. A bad signature, or an
//     unsigned request on a session that requires signing, fails with
//     STATUS_ACCESS_DENIED and the connection stays open. Anonymous and
//     guest sessions are never signed.
//   - Encryption for user sessions on 3.x ([MS-SMB2] 2.2.41, 3.1.4.3,
//     3.3.4.1.4, 3.3.5.2.1.1): AES-128-CCM on 3.0 and 3.0.2 and the
//     negotiated cipher (AES-128/256 CCM or GCM) on 3.1.1. Encrypted
//     requests are answered encrypted. [Options.EncryptData] and
//     [Options.EncryptShares] make the server require encryption per
//     session or per share; an unencrypted request there fails with
//     STATUS_ACCESS_DENIED and a bad TRANSFORM_HEADER closes the
//     connection. Anonymous and guest sessions are never encrypted.
//   - LOGOFF, TREE_CONNECT, TREE_DISCONNECT and ECHO.
//   - CREATE with FILE_OPEN of existing files and directories for read
//     access. Symbolic links in the share ([io/fs.ReadLink]) stop a CREATE with
//     STATUS_STOPPED_ON_SYMLINK and the Symbolic Link Error Response,
//     unless FILE_OPEN_REPARSE_POINT opens the final link itself.
//   - CLOSE, READ, QUERY_DIRECTORY, QUERY_INFO and the
//     FSCTL_GET_REPARSE_POINT IOCTL.
//   - FSCTL_VALIDATE_NEGOTIATE_INFO (3.3.5.15.12) on connections below
//     3.1.1; any mismatch, and any such request on 3.1.1, closes the
//     connection.
//   - Per-share user lists ([Options.ShareUsers]) checked at
//     TREE_CONNECT.
//   - Related and unrelated compound chains, the MessageId sequence window
//     (capped by [Options.MaxCredits]) and multi-credit requests.
//   - Asynchronous responses and SMB2 CANCEL ([MS-SMB2] 3.3.4.2,
//     3.3.5.16): [Options.Pend] picks requests that get an interim
//     STATUS_PENDING response and a delayed final one, or none until a
//     CANCEL answers them with STATUS_CANCELLED.
//   - CHANGE_NOTIFY ([MS-SMB2] 2.2.35, 3.3.5.19) on directory opens: the
//     server answers with an interim response and completes the request
//     when a test calls [Server.CompleteNotify] with the changes to
//     report, when a CANCEL names it, or with STATUS_NOTIFY_CLEANUP when
//     the handle is closed. [Server.PendingNotifies] counts the waiting
//     requests. The server watches no files itself.
//   - Share enumeration as Windows and Samba serve it. Every server has an
//     IPC$ share (ShareType PIPE) whose only pipe is srvsvc; other pipe
//     names fail with STATUS_OBJECT_NAME_NOT_FOUND. The pipe takes
//     connection-oriented DCE/RPC PDUs ([C706] 12.6, [MS-RPCE]) through
//     WRITE and FSCTL_PIPE_TRANSCEIVE and returns the answers one PDU per
//     message through the transceive output and READ, with
//     STATUS_BUFFER_OVERFLOW while a message has more to read. It
//     accepts a bind of srvsvc 3.0 with NDR 2.0 (any other context is
//     rejected in the bind_ack), alter_context, and requests for
//     NetrShareEnum ([MS-SRVS] 3.1.4.8): level 1 returns
//     [Options.ShareList], other levels ERROR_INVALID_LEVEL, other opnums
//     a nca_s_op_rng_error fault. Responses are split into fragments of
//     the size the bind negotiated or [Options.RPCMaxFrag]. Only
//     little-endian PDUs without authentication are accepted.
//
// WRITE and SET_INFO fail with STATUS_ACCESS_DENIED on disk shares;
// FLUSH, LOCK, OPLOCK_BREAK and other IOCTLs fail with
// STATUS_NOT_SUPPORTED.
//
// File metadata comes from the [io/fs.FS]: all four timestamps are the
// modification time, AllocationSize is the size rounded up to 4096 bytes
// and the IndexNumber is the 64-bit FNV-1a hash of the share-relative
// slash-separated path. Name lookups and directory patterns are
// case-sensitive.
package smbtest
