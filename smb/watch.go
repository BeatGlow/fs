package smb

import (
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"iter"
	"path"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/session"
)

var _ fs.Watcher = (*FS)(nil)

// Watch reports changes below dir until ctx is done or the caller stops the
// loop, with SMB2 CHANGE_NOTIFY on the whole subtree. See
// [github.com/BeatGlow/fs.Watch] for the contract and the package
// documentation for what the server reports. It holds one open-file slot
// (MaxOpenFiles) and one server handle while it runs. In host mode, the
// root lists shares and cannot be watched.
//
// A server that does not support CHANGE_NOTIFY gives an error that matches
// [errors.ErrUnsupported].
func (f *FS) Watch(ctx context.Context, dir string) iter.Seq2[fs.Change, error] {
	return func(yield func(fs.Change, error) bool) {
		f.watch(ctx, dir, yield)
	}
}

// watchState is what a watch holds on the server.
type watchState struct {
	k       *link // the link h belongs to, nil before the first open
	cl      *client.Client
	h       *client.Handle
	release func() // ends the use of a host-mode share
	w       *client.Watch
}

// stop cancels a pending request, then closes the handle if its link
// still works.
func (s *watchState) stop() {
	if s.w != nil {
		s.w.Cancel()
		s.w = nil
	}
	s.drop(true)
}

// drop gives up the handle. closeIt sends a CLOSE for it, which a handle
// of a dead link does not need.
func (s *watchState) drop(closeIt bool) {
	if s.h == nil {
		return
	}
	if closeIt && !s.k.dead() {
		s.cl.CloseDetached(s.h)
	}
	s.release()
	s.cl, s.h, s.release = nil, nil, nil
}

func (f *FS) watch(ctx context.Context, dir string, yield func(fs.Change, error) bool) {
	ctx, cancel, err := f.c.begin(ctx, "watch", dir)
	defer cancel()
	if err == nil {
		err = check("watch", dir)
	}
	full := f.full(dir)
	if err == nil && f.c.host && full == "." {
		err = &gofs.PathError{Op: "watch", Path: dir, Err: fmt.Errorf("the list of shares: %w", errors.ErrUnsupported)}
	}
	if err != nil {
		yield(fs.Change{}, err)
		return
	}
	select {
	case f.c.slots <- struct{}{}:
	case <-ctx.Done():
		yield(fs.Change{}, f.c.pathError("watch", dir, ctx.Err()))
		return
	case <-f.c.done:
		yield(fs.Change{}, f.c.pathError("watch", dir, gofs.ErrClosed))
		return
	}
	defer func() { <-f.c.slots }()

	var s watchState
	defer s.stop()
	// ready holds the changes of the last response. The next request goes
	// out before they are yielded, so changes made meanwhile are not lost.
	var ready []fs.Change
	for {
		reopened, err := f.arm(ctx, full, &s)
		if err != nil {
			for _, ch := range ready {
				if !yield(ch, nil) {
					return
				}
			}
			yield(fs.Change{}, f.c.pathError("watch", dir, err))
			return
		}
		if reopened {
			// A new connection: changes between the old request and this
			// one went unreported.
			ready = append(ready, fs.Change{Kind: fs.ChangeRescan, Path: dir})
		}
		for _, ch := range ready {
			if !yield(ch, nil) {
				return
			}
		}
		changes, rescan, err := s.w.Wait(ctx)
		s.w = nil
		if err != nil {
			if ctx.Err() != nil {
				yield(fs.Change{}, f.c.pathError("watch", dir, ctx.Err()))
				return
			}
			if f.lost(s.k, err) {
				ready = ready[:0]
				continue // arm dials again
			}
			yield(fs.Change{}, f.c.pathError("watch", dir, err))
			return
		}
		ready = ready[:0]
		if rescan {
			ready = append(ready, fs.Change{Kind: fs.ChangeRescan, Path: dir})
		}
		for _, ch := range changes {
			ch.Path = path.Join(dir, ch.Path)
			if ch.OldPath != "" {
				ch.OldPath = path.Join(dir, ch.OldPath)
			}
			ready = append(ready, ch)
		}
	}
}

// lost reports whether err says the connection k is gone, which arm repairs
// by dialing again. A server that broke the protocol is dropped but not
// trusted again for this watch.
func (f *FS) lost(k *link, err error) bool {
	switch {
	case errors.Is(err, session.ErrProtocol):
		f.c.invalidate(k, err)
		return false
	case goneStatus(err):
		f.c.invalidate(k, err)
		return true
	}
	return k.dead() && !f.c.closed.Load()
}

// arm makes sure s holds an open directory handle on the live link and a
// CHANGE_NOTIFY request on it. It reports whether the handle had to be
// opened on a newer link than the previous one.
func (f *FS) arm(ctx context.Context, full string, s *watchState) (reopened bool, err error) {
	err = f.c.call(ctx, func(ctx context.Context, k *link) error {
		if s.h == nil || s.k.gen != k.gen {
			prev := s.k != nil
			s.drop(false) // the old handle died with its link
			pl, err := f.c.target(ctx, k, f.root, full)
			if err != nil {
				return err
			}
			h, err := pl.cl.Open(ctx, pl.root, pl.path)
			if err != nil {
				pl.release()
				return err
			}
			if !h.Info.IsDir() {
				pl.cl.CloseDetached(h)
				pl.release()
				return errNotDir
			}
			s.k, s.cl, s.h, s.release = k, pl.cl, h, pl.release
			reopened = reopened || prev
		}
		w, err := s.cl.Watch(ctx, s.h)
		if err != nil {
			return err
		}
		s.w = w
		return nil
	})
	return reopened, err
}
