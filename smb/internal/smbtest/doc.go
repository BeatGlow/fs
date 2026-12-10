// Package smbtest is an in-process SMB server for tests, written from the
// specification independently of the client. It serves an [io/fs.FS] over
// real TCP and can inject faults.
//
// So far the server answers SMB2 NEGOTIATE ([MS-SMB2] 2.2.3, 2.2.4 and
// 3.3.5.4) and fails every other command with STATUS_NOT_SUPPORTED. It logs
// each request it receives; see [Server.Requests].
package smbtest
