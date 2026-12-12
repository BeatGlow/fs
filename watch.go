package fs

import (
	"context"
	"errors"
	"fmt"
	"iter"
)

// ChangeKind says what happened to a file or directory reported by [Watch].
type ChangeKind int

const (
	// ChangeCreated reports a new file or directory.
	ChangeCreated ChangeKind = iota + 1

	// ChangeRemoved reports a file or directory that no longer exists.
	ChangeRemoved

	// ChangeRenamed reports a file or directory that moved from
	// [Change.OldPath] to [Change.Path].
	ChangeRenamed

	// ChangeModified reports a file whose contents or metadata changed.
	ChangeModified

	// ChangeRescan reports that the server lost track of changes, or cannot
	// name them, so anything under [Change.Path] may have changed. The
	// caller lists the directory again.
	ChangeRescan
)

// String returns the kind's name in lower case, such as "created".
func (k ChangeKind) String() string {
	switch k {
	case ChangeCreated:
		return "created"
	case ChangeRemoved:
		return "removed"
	case ChangeRenamed:
		return "renamed"
	case ChangeModified:
		return "modified"
	case ChangeRescan:
		return "rescan"
	}
	return fmt.Sprintf("ChangeKind(%d)", int(k))
}

// Change is one change reported by [Watch].
type Change struct {
	// Kind says what happened.
	Kind ChangeKind

	// Path is the name of the file or directory, in the form [io/fs.ValidPath]
	// accepts, relative to the root of the watched file system (not to the
	// watched directory). For [ChangeRescan] it is the directory to list
	// again.
	Path string

	// OldPath is the former name for [ChangeRenamed], and empty otherwise.
	OldPath string
}

// Watcher is implemented by a file system that can report changes below a
// directory. See [Watch].
type Watcher interface {
	// Watch reports changes below dir until ctx is done or the caller stops
	// the loop. See [Watch] for the contract.
	Watch(ctx context.Context, dir string) iter.Seq2[Change, error]
}

// Watch reports changes below dir in f, as they happen, until ctx is done or
// the loop breaks. It uses f's own Watch method when f is a [Watcher].
//
// The sequence yields one Change per change the server reports. An error
// that ends the watch is yielded as (Change{}, err) and the sequence ends.
// When ctx is done the sequence ends with an error wrapping ctx.Err(). A
// [ChangeRescan] means changes may have been missed, for example across a
// reconnect, and the caller lists dir again.
//
// How deep the watch reaches depends on the protocol, and each package
// documents it: smb reports the whole tree below dir, webdav only the members
// of dir itself, and upnp reports a rescan for any change on the server.
//
// If f cannot watch, the sequence yields one error that matches
// [errors.ErrUnsupported], and the caller falls back to polling.
func Watch(ctx context.Context, f FS, dir string) iter.Seq2[Change, error] {
	if w, ok := f.(Watcher); ok {
		return w.Watch(ctx, dir)
	}
	return func(yield func(Change, error) bool) {
		yield(Change{}, &PathError{Op: "watch", Path: dir, Err: fmt.Errorf("%s: %w", f.Type(), errors.ErrUnsupported)})
	}
}
