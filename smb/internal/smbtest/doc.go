// Package smbtest is an in-process SMB server for tests, written from the
// specification independently of the client. It serves an [io/fs.FS] over
// real TCP and can inject faults.
package smbtest
