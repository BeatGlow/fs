// Package ftptest implements an in-process FTP server for tests of package ftp.
//
// It serves an [io/fs.FS] on real TCP sockets, speaks enough RFC 959, 2389,
// 2428, 3659 and 4217 for a read-only client, and has switches for the faults
// and dialects that real servers show.
package ftptest
