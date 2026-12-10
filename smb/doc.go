// Package smb is a read-only file system on an SMB 2 or 3 server,
// registered for smb:// URLs:
//
//	smb://host[:port]/share[/path]
//
// This version logs in anonymously only, without signing or encryption,
// and opens shares that allow that, such as guest shares on a NAS or a
// music player. [Dial] and [io/fs] operations work as for the other file
// systems of this module: listings carry full file information, a stat
// costs one round trip at any depth, and symbolic links inside the share
// are followed. Still to come: password logins,
// signing, encryption, share listing, reconnects.
//
// The client is a clean-room implementation: see the SMB paragraph in
// AGENTS.md for the references it may be written from.
package smb
