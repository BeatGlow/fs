package fs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"io/fs"
	"iter"
	"net/url"
	"strconv"
	"time"
)

// Cache stores the results of Stat and ReadDir calls, keyed by a file system
// identity and a path. [Cached] is its only user in this module; [NewMemoryCache]
// and [NewDiskCache] are the implementations.
//
// A Cache holds metadata only: name, size, mode, modification time and, for a
// listing, the entries with the same fields. It never holds file contents.
// [FileInfo.Sys] is not stored; a [FileInfo] returned by a Cache has a nil Sys,
// and does not implement [IdentityInfo].
//
// Each Put records the time at which the data was read from the file system.
// The Get methods return that time so the caller decides what is fresh; a
// Cache does not expire entries on its own, it only evicts them to stay
// within its bound. A Cache may also drop any entry at any time, so a miss
// never means the file does not exist.
//
// Methods are safe for concurrent use. Slices and values returned by Get are
// the caller's to keep and change.
type Cache interface {
	// GetStat returns the stored result of a Stat of name in the file system
	// identified by id, and when it was stored. If the stored info was a
	// [TypedFileInfo] the result is too.
	GetStat(id, name string) (info FileInfo, at time.Time, ok bool)

	// PutStat stores info for name under id. at is the time info was read.
	PutStat(id, name string, info FileInfo, at time.Time)

	// GetDir returns the stored listing of the directory name under id, and
	// when it was stored. The entries' Info methods answer from the store
	// and never fail.
	GetDir(id, name string) (entries []DirEntry, at time.Time, ok bool)

	// PutDir stores a listing for the directory name under id. at is the
	// time it was read. If calling Info on an entry fails, the listing is
	// not stored.
	PutDir(id, name string, entries []DirEntry, at time.Time)

	// Invalidate removes the stored stat and the stored listing of name
	// under id.
	Invalidate(id, name string)
}

// CacheOption configures [Cached].
type CacheOption func(*cacheConfig)

type cacheConfig struct {
	key string
}

// WithCacheKey sets the identity of the file system in the cache keys. Two file
// systems that serve different data must have different keys, or one will be
// answered with the other's metadata. Use the source URL, without the
// password: for a file system opened with [Open], pass the URL after
// [RequestURL]. [WithCacheURL] does that.
//
// The key is combined with the file system's Type. It is hashed before it is
// written to disk by [NewDiskCache].
//
// Without a key or URL, [Cached] gives the file system a random identity that
// lives as long as the returned FS. Nothing is shared with another wrapper and
// nothing survives a restart, so a [NewDiskCache] only helps with that option.
func WithCacheKey(key string) CacheOption {
	return func(c *cacheConfig) { c.key = key }
}

// WithCacheURL is [WithCacheKey] with the string form of [RequestURL](u): the
// password and the fragment are removed, the user name and the query are
// kept. A nil u leaves the key as it was.
func WithCacheURL(u *url.URL) CacheOption {
	return func(c *cacheConfig) {
		if u != nil {
			c.key = RequestURL(u).String()
		}
	}
}

// Cached returns an FS that serves Stat, StatContext, StatTyped, ReadDir and
// their Context variants from c while an entry is younger than ttl. When the
// entry is missing or older, it asks f, stores the result in c and returns it.
// Errors are never stored. Everything else is passed to f unchanged: Open,
// reads, ReadFile, Type and Close. Sub returns a cached FS for the
// subdirectory, with its own key in the same cache.
//
// Caching is off unless a caller wraps a file system. Cached returns f itself
// when c is nil or ttl is not positive.
//
// ttl is the only freshness rule. A file added, removed or changed on the
// server is invisible, or wrong, until the entry's ttl runs out, so a library
// scanner that rescans a tree sees the old tree for up to ttl. Use
// [InvalidateCached] to drop a path early. A cache hit also costs no request, so
// a stale entry says nothing about the server's current state.
//
// A listing is stored together with each entry's [DirEntry.Info], which Cached
// reads with [EntryInfoContext] when it stores the listing. On a file system
// where Info makes a request this costs one request per entry on a miss. A
// value served from the cache has a nil Sys and does not implement
// [IdentityInfo].
//
// The key of an entry combines f.Type(), the identity set with
// [WithCacheKey] or [WithCacheURL], and the path. See those options for how
// to keep servers apart.
func Cached(f FS, c Cache, ttl time.Duration, opts ...CacheOption) FS {
	if c == nil || ttl <= 0 {
		return f
	}
	var cfg cacheConfig
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	if cfg.key == "" {
		var b [16]byte
		_, _ = rand.Read(b[:]) // never fails since Go 1.24
		cfg.key = "anon:" + hex.EncodeToString(b[:])
	}
	return newCachedFS(f, c, ttl, f.Type()+"\x00"+cfg.key)
}

func newCachedFS(f FS, c Cache, ttl time.Duration, id string) *cachedFS {
	return &cachedFS{FS: f, cache: c, ttl: ttl, id: id, now: time.Now}
}

// InvalidateCached removes the stored stat and listing of name, and the listing
// of its parent directory, from the cache behind f. It does nothing when f was
// not returned by [Cached].
func InvalidateCached(f FS, name string) {
	w, ok := f.(*cachedFS)
	if !ok || !fs.ValidPath(name) {
		return
	}
	w.cache.Invalidate(w.id, name)
	if name != "." {
		dir := "."
		for i := len(name) - 1; i >= 0; i-- {
			if name[i] == '/' {
				dir = name[:i]
				break
			}
		}
		w.cache.Invalidate(w.id, dir)
	}
}

type cachedFS struct {
	FS

	cache Cache
	ttl   time.Duration
	id    string
	now   func() time.Time
}

var (
	_ FS          = (*cachedFS)(nil)
	_ ReadFileFS  = (*cachedFS)(nil)
	_ ReadDirFS   = (*cachedFS)(nil)
	_ StatFS      = (*cachedFS)(nil)
	_ SubFS       = (*cachedFS)(nil)
	_ TypedStatFS = (*cachedFS)(nil)
	_ io.Closer   = (*cachedFS)(nil)
)

// fresh reports whether an entry stored at t may be served. A time in the
// future, which only a damaged or hostile store holds, is not fresh.
func (w *cachedFS) fresh(t time.Time) bool {
	age := w.now().Sub(t)
	return age >= 0 && age < w.ttl
}

func (w *cachedFS) ReadFile(name string) ([]byte, error) { return w.ReadFileContext(noCtx, name) }

func (w *cachedFS) Stat(name string) (FileInfo, error) { return w.StatContext(noCtx, name) }

func (w *cachedFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	ti, err := w.StatTypedContext(ctx, name)
	if err != nil {
		return nil, err
	}
	return ti, nil
}

func (w *cachedFS) StatTyped(name string) (TypedFileInfo, error) {
	return w.StatTypedContext(noCtx, name)
}

func (w *cachedFS) StatTypedContext(ctx context.Context, name string) (TypedFileInfo, error) {
	if err := checkCtx(ctx, "stat", name); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) {
		return statTypedCtx(ctx, w.FS, name)
	}
	if fi, at, ok := w.cache.GetStat(w.id, name); ok && w.fresh(at) {
		kind := w.Type()
		if t, ok := fi.(TypedFileInfo); ok && t.FSType() != "" {
			kind = t.FSType()
		}
		return WithFSType(fi, kind), nil
	}
	ti, err := statTypedCtx(ctx, w.FS, name)
	if err != nil {
		return nil, err
	}
	w.cache.PutStat(w.id, name, ti, w.now())
	return ti, nil
}

func (w *cachedFS) ReadDir(name string) ([]DirEntry, error) { return w.ReadDirContext(noCtx, name) }

func (w *cachedFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", name); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) {
		return w.FS.ReadDirContext(ctx, name)
	}
	if des, at, ok := w.cache.GetDir(w.id, name); ok && w.fresh(at) {
		return des, nil
	}
	des, err := w.FS.ReadDirContext(ctx, name)
	if err != nil {
		return des, err
	}
	snap, ok := snapshotEntries(ctx, des)
	if ok {
		w.cache.PutDir(w.id, name, snap, w.now())
	}
	return des, nil
}

// Sub returns a cached FS for dir, sharing the cache with w under its own key.
func (w *cachedFS) Sub(dir string) (fs.FS, error) {
	sub, err := Sub(w.FS, dir)
	if err != nil {
		return nil, err
	}
	if dir == "." {
		return w, nil
	}
	return newCachedFS(sub, w.cache, w.ttl, w.id+"\x00sub\x00"+strconv.Quote(dir)), nil
}

// Watch forwards to the wrapped file system through [Watch], so wrapping a
// source in a cache keeps it watchable. Changes do not touch the cache: a
// caller that wants fresh metadata after a change calls [InvalidateCached].
func (w *cachedFS) Watch(ctx context.Context, dir string) iter.Seq2[Change, error] {
	return Watch(ctx, w.FS, dir)
}

// Ping forwards to the wrapped file system through [Ping].
func (w *cachedFS) Ping(ctx context.Context) error { return Ping(ctx, w.FS) }

// Close closes the wrapped file system if it has a Close method. It does not
// close the cache, which may be shared.
func (w *cachedFS) Close() error {
	if c, ok := w.FS.(io.Closer); ok {
		return c.Close()
	}
	return nil
}
