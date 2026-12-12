package upnp

import (
	"context"
	"iter"
	"time"

	"github.com/BeatGlow/fs"
)

var _ fs.Watcher = (*FS)(nil)

// Watch reports that dir may have changed, until ctx is done or the caller
// stops the loop. It polls [FS.SystemUpdateID] every Options.WatchInterval.
// See [github.com/BeatGlow/fs.Watch] for the contract.
//
// The first poll only records the current ID and yields nothing. Each later
// poll that sees a different ID yields one [fs.ChangeRescan] with Path dir.
// UPnP cannot name the items that changed, and the ID covers the whole
// content directory, so dir is not checked against it: a change anywhere
// gives a rescan of every watched directory. The listing cache is marked stale
// first, so the caller's next listing asks the server again.
//
// A failed poll ends the watch with its error.
func (f *FS) Watch(ctx context.Context, dir string) iter.Seq2[fs.Change, error] {
	return func(yield func(fs.Change, error) bool) {
		f.watch(ctx, dir, yield)
	}
}

func (f *FS) watch(ctx context.Context, dir string, yield func(fs.Change, error) bool) {
	if err := check("watch", dir); err != nil {
		yield(fs.Change{}, err)
		return
	}
	last, err := f.SystemUpdateID(ctx)
	if err != nil {
		yield(fs.Change{}, err)
		return
	}
	timer := time.NewTimer(f.c.opts.WatchInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			yield(fs.Change{}, f.c.pathError("watch", dir, ctx.Err()))
			return
		case <-timer.C:
		}
		id, err := f.SystemUpdateID(ctx)
		if err != nil {
			yield(fs.Change{}, err)
			return
		}
		if id != last {
			last = id
			f.c.cache.expire()
			if !yield(fs.Change{Kind: fs.ChangeRescan, Path: dir}, nil) {
				return
			}
		}
		timer.Reset(f.c.opts.WatchInterval)
	}
}
