package http

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http/internal/index"
)

// Attr is what the server told us about a file or directory. It is the Sys
// value of the FileInfo that Stat and ReadDir return.
type Attr struct {
	// ETag is the entity tag as the server sent it, with quotes. Empty for
	// entries learned from a listing and for servers that send none.
	ETag string

	// ContentType is the Content-Type of a file. Empty for entries learned
	// from a listing.
	ContentType string

	// LastModified is the modification time. It is the zero time when the
	// server gave none.
	LastModified time.Time

	// SizeExact is false when the size was parsed from a rounded HTML value
	// such as "1.2K". Stat and Open always give exact sizes.
	SizeExact bool

	// Format is the listing format the entry was learned from, or
	// FormatAuto when it came from response headers.
	Format Format
}

const (
	modeDir  = pfs.ModeDir | 0o555
	modeFile = pfs.FileMode(0o444)
)

// fileInfo implements fs.FileInfo, fs.DirEntry and fs.IdentityInfo.
type fileInfo struct {
	name string
	size int64
	mode pfs.FileMode
	mod  time.Time
	attr Attr
}

var (
	_ pfs.FileInfo     = (*fileInfo)(nil)
	_ pfs.DirEntry     = (*fileInfo)(nil)
	_ pfs.IdentityInfo = (*fileInfo)(nil)
)

func (i *fileInfo) Name() string       { return i.name }
func (i *fileInfo) Size() int64        { return i.size }
func (i *fileInfo) Mode() pfs.FileMode { return i.mode }
func (i *fileInfo) ModTime() time.Time { return i.mod }
func (i *fileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i *fileInfo) Sys() any           { a := i.attr; return &a }

// Type implements fs.DirEntry.
func (i *fileInfo) Type() pfs.FileMode { return i.mode.Type() }

// Info implements fs.DirEntry.
func (i *fileInfo) Info() (pfs.FileInfo, error) { return i, nil }

// FileID is always empty: HTTP has no file identity.
func (i *fileInfo) FileID() string { return "" }

// Version is the ETag when the server sent one. Otherwise it is derived from
// Last-Modified and the size, if both are known exactly, and empty if not.
func (i *fileInfo) Version() string {
	if i.attr.ETag != "" {
		return i.attr.ETag
	}
	if !i.attr.LastModified.IsZero() && i.attr.SizeExact && !i.IsDir() {
		return "lm:" + strconv.FormatInt(i.attr.LastModified.UnixNano(), 36) + ":s:" + strconv.FormatInt(i.size, 36)
	}
	return ""
}

func (i *fileInfo) String() string { return pfs.FormatFileInfo(i) }

// fillInfo sets the zero fileInfo fi from a listing entry.
func fillInfo(fi *fileInfo, e index.Entry, kind index.Kind) {
	fi.name, fi.mode, fi.attr = e.Name, modeFile, Attr{Format: formatOf(kind)}
	if e.Dir {
		fi.mode = modeDir
	}
	if e.Other {
		fi.mode = pfs.ModeIrregular | 0o444
	}
	fi.size = e.Size
	fi.attr.SizeExact = e.SizeExact
	// A directory's mtime is dropped: Stat cannot learn it without listing
	// the parent, and Info and Stat must agree.
	if e.ModTimeKnown && !e.Dir {
		fi.mod = e.ModTime
		fi.attr.LastModified = e.ModTime
	}
}

// lazyEntry is a directory entry whose size the listing did not give. Info
// asks the server with one HEAD, once, when Options.StatMissing is set.
type lazyEntry struct {
	fsys   *FS
	path   string // io/fs path below the FS root, for Stat
	listed *fileInfo

	mu       sync.Mutex // guards the fields below; never held during the HEAD
	resolved *fileInfo
	flight   *infoFlight // the HEAD in progress, if any
}

// infoFlight is one HEAD that several Info callers may wait for. done is
// closed after fi, err and retry are set.
type infoFlight struct {
	done  chan struct{}
	fi    *fileInfo
	err   error
	retry bool // the caller that ran it gave up: waiters must fetch again
}

var _ pfs.DirEntry = (*lazyEntry)(nil)

func (e *lazyEntry) Name() string       { return e.listed.name }
func (e *lazyEntry) IsDir() bool        { return false }
func (e *lazyEntry) Type() pfs.FileMode { return e.listed.mode.Type() }

// Info returns the entry's file info, fetching it on the first call.
func (e *lazyEntry) Info() (pfs.FileInfo, error) { return e.InfoContext(noCtx) }

// InfoContext is Info under ctx. A failed fetch is not cached, so a later
// call tries again. If the name has turned into a directory or vanished, the
// error says so.
//
// Concurrent calls share one HEAD. A call that waits for another's HEAD
// returns as soon as its own ctx ends. If the call that runs the HEAD is
// cancelled, the others do not inherit its error; one of them runs the HEAD
// again under its own ctx.
func (e *lazyEntry) InfoContext(ctx context.Context) (pfs.FileInfo, error) {
	if ctx == nil {
		ctx = context.Background() // Info passes noCtx
	}
	for {
		e.mu.Lock()
		if e.resolved != nil {
			rf := e.resolved
			e.mu.Unlock()
			return rf, nil
		}
		if f := e.flight; f != nil {
			e.mu.Unlock()
			select {
			case <-f.done:
			case <-ctx.Done():
				return nil, &pfs.PathError{Op: "stat", Path: e.path, Err: ctx.Err()}
			}
			if f.retry {
				continue
			}
			if f.err != nil {
				return nil, f.err
			}
			return f.fi, nil
		}
		f := &infoFlight{done: make(chan struct{})}
		e.flight = f
		e.mu.Unlock()
		return e.runFlight(ctx, f)
	}
}

// runFlight performs the HEAD for f and publishes the result, also when the
// fetch panics.
func (e *lazyEntry) runFlight(ctx context.Context, f *infoFlight) (pfs.FileInfo, error) {
	var fi *fileInfo
	err := errors.New("http: stat did not finish")
	defer func() {
		e.mu.Lock()
		e.flight = nil
		if err == nil {
			e.resolved = fi
		}
		f.fi, f.err = fi, err
		f.retry = err != nil && ctx.Err() != nil
		e.mu.Unlock()
		close(f.done)
	}()
	fi, err = e.fetch(ctx)
	if err != nil {
		return nil, err
	}
	return fi, nil
}

// fetch asks the server for the entry's attributes.
func (e *lazyEntry) fetch(ctx context.Context) (*fileInfo, error) {
	info, err := e.fsys.StatContext(ctx, e.path)
	if err != nil {
		return nil, err
	}
	rf, ok := info.(*fileInfo)
	if !ok || rf.IsDir() {
		return nil, &pfs.PathError{Op: "stat", Path: e.path, Err: pfs.ErrInvalid}
	}
	return rf, nil
}
