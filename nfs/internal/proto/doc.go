// Package proto defines the version-neutral interface between package nfs and
// its protocol backends.
//
// NFSv4.x is the only backend today; NFSv3 comes later.
//
// A [Backend] resolves names to opaque [Handle] values, reads attributes,
// directories, symlinks and file data, and nothing else: the library is
// read-only. Backends report server failures as [*StatusError], which maps
// the common statuses to the [io/fs] sentinel errors.
package proto
