package webdav

import (
	"context"
	"iter"
	"path"
	"time"

	"github.com/BeatGlow/fs"
)

var _ fs.Watcher = (*FS)(nil)

// Watch reports changes to the members of dir until ctx is done or the caller
// stops the loop. It polls [FS.Changes] (the sync-collection report of RFC
// 6578) every Options.WatchInterval. See [github.com/BeatGlow/fs.Watch] for
// the contract.
//
// The first poll only records the collection's state and yields nothing:
// the watch reports changes made after it starts, so the caller lists dir
// itself for what is there now. Later polls yield [fs.ChangeCreated] for a
// new member, [fs.ChangeModified] for one the watch already knew about and
// [fs.ChangeRemoved] for a deleted one. WebDAV has no rename in the report, so
// a rename shows up as a removal of the old name and a creation of the new
// one. Paths are relative to the root of the FS.
//
// Only the members of dir itself are reported (sync level 1). A change deeper
// in the tree needs a watch on that directory, and a directory's sync token
// does not have to move when a descendant changes.
//
// When the server no longer accepts the sync token, or cuts the history short,
// Watch yields one [fs.ChangeRescan] for dir and starts again from a fresh
// token. A change made between two polls of the same member is reported once.
//
// A server without sync-collection (Apache mod_dav, or Options.DisableSync)
// gives [ErrSyncUnsupported], which matches [errors.ErrUnsupported]. Other
// errors end the watch.
func (f *FS) Watch(ctx context.Context, dir string) iter.Seq2[fs.Change, error] {
	return func(yield func(fs.Change, error) bool) {
		f.watch(ctx, dir, yield)
	}
}

func (f *FS) watch(ctx context.Context, dir string, yield func(fs.Change, error) bool) {
	cs, err := f.Changes(ctx, dir, "")
	if err != nil {
		yield(fs.Change{}, err)
		return
	}
	known := knownNames(cs)
	token := cs.Token

	timer := time.NewTimer(f.c.opts.WatchInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			yield(fs.Change{}, f.c.pathError("watch", dir, ctx.Err()))
			return
		case <-timer.C:
		}
		cs, err = f.Changes(ctx, dir, token)
		if err != nil {
			yield(fs.Change{}, err)
			return
		}
		token = cs.Token
		if cs.Full {
			known = knownNames(cs)
			if !yield(fs.Change{Kind: fs.ChangeRescan, Path: dir}, nil) {
				return
			}
		} else {
			for _, n := range cs.Removed {
				delete(known, n)
				if !yield(fs.Change{Kind: fs.ChangeRemoved, Path: path.Join(dir, n)}, nil) {
					return
				}
			}
			for _, e := range cs.Changed {
				kind := fs.ChangeCreated
				if _, ok := known[e.Name()]; ok {
					kind = fs.ChangeModified
				}
				known[e.Name()] = struct{}{}
				if !yield(fs.Change{Kind: kind, Path: path.Join(dir, e.Name())}, nil) {
					return
				}
			}
		}
		timer.Reset(f.c.opts.WatchInterval)
	}
}

// knownNames returns the names of the members a full result lists.
func knownNames(cs *ChangeSet) map[string]struct{} {
	m := make(map[string]struct{}, len(cs.Changed))
	for _, e := range cs.Changed {
		m[e.Name()] = struct{}{}
	}
	return m
}
