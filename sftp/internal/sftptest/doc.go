// Package sftptest implements an in-process SFTP server for tests.
//
// [NewServer] starts an SSH server on 127.0.0.1:0, built on
// [golang.org/x/crypto/ssh], with password and public-key authentication, a
// generated ed25519 host key and an "sftp" subsystem. The subsystem is a
// small read-only SFTP v3 implementation over an [io/fs.FS], written against
// the draft and nothing else, so tests do not depend on a real sshd.
//
// [NewBackend] and [Backend.Serve] run just the SFTP side over any
// [io.ReadWriteCloser], such as one end of a [net.Pipe], for tests of the
// client that do not need SSH.
//
// The server answers requests concurrently, so a delayed reply can overtake a
// later one; set [Options.Serial] for strict order. [Faults] injects errors,
// delays, short reads, oversized packets, wrong request IDs, dropped
// connections and requests that are never answered. [Stats] counts requests
// by type, so a test can check that a client sent no write operations.
//
// Symbolic links come from the file system: an [io/fs.FS] that implements
// [io/fs.ReadLinkFS], such as [testing/fstest.MapFS] with a [io/fs.ModeSymlink]
// entry whose Data is the target.
package sftptest
