package http

import (
	"strconv"
	"time"

	pfs "personal/fs"
	"personal/fs/http/internal/index"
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

func infoFromEntry(e index.Entry, kind index.Kind) *fileInfo {
	fi := &fileInfo{name: e.Name, mode: modeFile, attr: Attr{Format: formatOf(kind)}}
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
	return fi
}
