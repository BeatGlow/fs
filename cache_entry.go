package fs

import (
	"context"
	"io/fs"
	"slices"
	"time"
)

// cachedInfo is the metadata a [Cache] keeps for one file. It is immutable.
type cachedInfo struct {
	name string
	size int64
	mode FileMode
	mod  time.Time
	kind string // Type of the file system that served the file, "" if unknown
}

var _ TypedFileInfo = cachedInfo{}

func (i cachedInfo) Name() string       { return i.name }
func (i cachedInfo) Size() int64        { return i.size }
func (i cachedInfo) Mode() FileMode     { return i.mode }
func (i cachedInfo) ModTime() time.Time { return i.mod }
func (i cachedInfo) IsDir() bool        { return i.mode.IsDir() }
func (i cachedInfo) Sys() any           { return nil }
func (i cachedInfo) FSType() string     { return i.kind }

func (i cachedInfo) String() string { return fs.FormatFileInfo(i) }

// newCachedInfo copies the metadata of fi. The modification time loses its
// monotonic reading and zone, as it would on disk.
func newCachedInfo(fi FileInfo) cachedInfo {
	if c, ok := fi.(cachedInfo); ok {
		return c
	}
	i := cachedInfo{
		name: fi.Name(),
		size: fi.Size(),
		mode: fi.Mode(),
		mod:  normTime(fi.ModTime()),
	}
	if t, ok := fi.(TypedFileInfo); ok {
		i.kind = t.FSType()
	}
	return i
}

func normTime(t time.Time) time.Time { return time.Unix(t.Unix(), int64(t.Nanosecond())).UTC() }

// cachedEntry is a directory entry whose Info is already known.
type cachedEntry struct{ info cachedInfo }

var _ DirEntry = cachedEntry{}

func (e cachedEntry) Name() string            { return e.info.name }
func (e cachedEntry) IsDir() bool             { return e.info.mode.IsDir() }
func (e cachedEntry) Type() FileMode          { return e.info.mode.Type() }
func (e cachedEntry) Info() (FileInfo, error) { return e.info, nil }
func (e cachedEntry) String() string          { return fs.FormatDirEntry(e) }

// snapshotEntries copies the metadata of des, reading each Info under ctx.
// It reports false, and nothing else, when any Info fails.
func snapshotEntries(ctx context.Context, des []DirEntry) ([]DirEntry, bool) {
	out := make([]DirEntry, len(des))
	for i, d := range des {
		if c, ok := d.(cachedEntry); ok {
			out[i] = c
			continue
		}
		fi, err := EntryInfoContext(ctx, d)
		if err != nil {
			return nil, false
		}
		info := newCachedInfo(fi)
		info.name = d.Name()
		info.kind = ""
		out[i] = cachedEntry{info: info}
	}
	return out, true
}

// cloneEntries returns a copy of the slice; the entries are immutable.
func cloneEntries(des []DirEntry) []DirEntry { return slices.Clone(des) }
