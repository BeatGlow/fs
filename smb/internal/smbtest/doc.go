// Package smbtest is an in-process SMB2 and SMB3 server for tests, written
// from the specifications independently of the client. It serves the
// [io/fs.FS] values in [Options.Shares] read-only over real TCP on
// 127.0.0.1, logs every request (see [Server.Requests]) and can inject
// faults.
//
// The server implements the parts of [MS-SMB2] 3.3.5 that a read-only
// client needs:
//
//   - NEGOTIATE for dialects 2.0.2 to 3.1.1.
//   - SESSION_SETUP with SPNEGO ([MS-SPNG], RFC 4178) and NTLM ([MS-NLMP]).
//     Only anonymous logons succeed; other users get
//     STATUS_LOGON_FAILURE. Replies are never signed.
//   - LOGOFF, TREE_CONNECT, TREE_DISCONNECT and ECHO.
//   - CREATE with FILE_OPEN of existing files and directories for read
//     access. Symbolic links in the share (fs.ReadLink) stop a CREATE with
//     STATUS_STOPPED_ON_SYMLINK and the Symbolic Link Error Response,
//     unless FILE_OPEN_REPARSE_POINT opens the final link itself.
//   - CLOSE, READ, QUERY_DIRECTORY, QUERY_INFO and the
//     FSCTL_GET_REPARSE_POINT IOCTL.
//   - Related and unrelated compound chains, the MessageId sequence window
//     and multi-credit requests.
//
// WRITE and SET_INFO fail with STATUS_ACCESS_DENIED; FLUSH, LOCK,
// CHANGE_NOTIFY, OPLOCK_BREAK and other IOCTLs fail with
// STATUS_NOT_SUPPORTED.
//
// File metadata comes from the fs.FS: all four timestamps are the
// modification time, AllocationSize is the size rounded up to 4096 bytes
// and the IndexNumber is the 64-bit FNV-1a hash of the share-relative
// slash-separated path. Name lookups and directory patterns are
// case-sensitive.
package smbtest
