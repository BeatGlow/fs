package nfs3

import (
	"errors"
	"fmt"
	"strings"
)

// ErrBadReply reports a reply that violates the protocol or one of the
// limits in this package: a READ that returns more than was asked for, a
// directory listing larger than the requested count, an empty file handle,
// and so on. A reply that is not valid XDR fails with an error from package
// xdr instead.
var ErrBadReply = errors.New("nfs3: bad reply")

// ErrBadName is reported for a LOOKUP name that is empty, longer than
// [MaxNameLen] or contains a slash or NUL byte.
var ErrBadName = errors.New("nfs3: invalid name component")

// Error is a failed NFSv3 procedure: the server answered with a status other
// than NFS3_OK. Use [errors.As] to reach it.
type Error struct {
	Op     string   // procedure name without the NFSPROC3_ prefix, for example "LOOKUP"
	Status Nfsstat3 // the status from the reply, never NFS3_OK
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("nfs3: %s failed: %v", e.Op, e.Status)
}

// Retryable reports whether e asks the client to try again later.
func (e *Error) Retryable() bool { return e.Status.Retryable() }

// Retryable reports whether the server asked the client to try again:
// NFS3ERR_JUKEBOX, which RFC 1813 section 2.6 defines as "the file is
// temporarily unavailable".
func (s Nfsstat3) Retryable() bool { return s == NFS3ERR_JUKEBOX }

// MountError is a failed MOUNT procedure: the server answered with a status
// other than MNT3_OK.
type MountError struct {
	Op     string     // "MNT"
	Status Mountstat3 // the status from the reply, never MNT3_OK
}

// Error implements error.
func (e *MountError) Error() string {
	return fmt.Sprintf("nfs3: mount %s failed: %v", e.Op, e.Status)
}

// statusErr returns an [*Error] for st, or nil for NFS3_OK.
func statusErr(proc string, st Nfsstat3) error {
	if st == NFS3_OK {
		return nil
	}
	return &Error{Op: proc, Status: st}
}

// ValidName reports whether name is usable as a LOOKUP component: see
// [ErrBadName]. "." and ".." are valid; RFC 1813 section 3.3.3 lets a server
// resolve them.
func ValidName(name string) error {
	if name == "" || len(name) > MaxNameLen || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("%w: %q", ErrBadName, name)
	}
	return nil
}
