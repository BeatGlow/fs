package webdav

import (
	gofs "io/fs"
	"time"

	"github.com/BeatGlow/fs"
)

// Attr holds the WebDAV properties of a file or collection. It is the Sys
// value of the [gofs.FileInfo] that [FS] returns: use a type assertion to
// *Attr.
type Attr struct {
	// ETag is DAV:getetag verbatim, including the quotes and any W/
	// prefix. Empty when the server sends none.
	ETag string

	// ContentType is DAV:getcontenttype.
	ContentType string

	// DisplayName is DAV:displayname. The entry name always comes from the
	// href, never from this property.
	DisplayName string

	// Created is DAV:creationdate. It is the zero time when absent.
	Created time.Time

	// FileID is oc:fileid when the "oc" extension is enabled and the
	// server sends it. Core WebDAV has no file identity, so it is empty
	// otherwise.
	FileID string

	// Size is oc:size for collections when the "oc" extension is enabled
	// and the server sends it, else 0.
	Size int64
}

// fileInfo implements fs.FileInfo and [github.com/BeatGlow/fs.IdentityInfo].
type fileInfo struct {
	name string
	size int64 // -1 when the server sent no length
	mod  time.Time
	dir  bool
	attr Attr
}

var _ fs.IdentityInfo = (*fileInfo)(nil)

func (fi *fileInfo) Name() string { return fi.name }

// Size returns the length in bytes, or 0 for collections and for files whose
// length the server did not report.
func (fi *fileInfo) Size() int64 { return max(fi.size, 0) }

func (fi *fileInfo) ModTime() time.Time { return fi.mod }
func (fi *fileInfo) IsDir() bool        { return fi.dir }

// Mode returns ModeDir|0555 for collections and 0444 for files. WebDAV has
// no permission bits.
func (fi *fileInfo) Mode() gofs.FileMode {
	if fi.dir {
		return gofs.ModeDir | 0o555
	}
	return 0o444
}

// Sys returns a copy of the properties as [*Attr].
func (fi *fileInfo) Sys() any { a := fi.attr; return &a }

// FileID returns oc:fileid, or "" when the server has none.
func (fi *fileInfo) FileID() string { return fi.attr.FileID }

// Version returns the ETag verbatim, or "" when there is none.
func (fi *fileInfo) Version() string { return fi.attr.ETag }

func (fi *fileInfo) String() string { return fs.FormatFileInfo(fi) }

// dirEntry adapts a fileInfo to fs.DirEntry. err is a problem with the
// entry's property values, reported by Info.
type dirEntry struct {
	info *fileInfo
	err  error
}

func (e dirEntry) Name() string        { return e.info.name }
func (e dirEntry) IsDir() bool         { return e.info.dir }
func (e dirEntry) Type() gofs.FileMode { return e.info.Mode().Type() }
func (e dirEntry) Info() (gofs.FileInfo, error) {
	if e.err != nil {
		return nil, &gofs.PathError{Op: "info", Path: e.info.name, Err: e.err}
	}
	return e.info, nil
}
func (e dirEntry) String() string { return fs.FormatDirEntry(e) }
