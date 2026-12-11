package smb

import (
	gofs "io/fs"
	"strconv"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// File attribute bits of [Attr.Attributes] (MS-FSCC section 2.6).
const (
	AttrReadonly     = wire.AttrReadonly
	AttrHidden       = wire.AttrHidden
	AttrSystem       = wire.AttrSystem
	AttrDirectory    = wire.AttrDirectory
	AttrArchive      = wire.AttrArchive
	AttrReparsePoint = wire.AttrReparsePoint
)

// ReparseTagSymlink is the reparse tag of a symbolic link.
const ReparseTagSymlink = wire.ReparseTagSymlink

// Attr holds what the server reports about a file. It is the Sys value of
// the [io/fs.FileInfo] values this package returns: use a type assertion
// to *Attr. Times are UTC; a time the server left unset is zero.
type Attr struct {
	// FileID is the server's 64-bit file id, 0 when it has none.
	FileID uint64

	// VolumeSerial is the share's volume serial number.
	VolumeSerial uint32

	// Attributes holds the Attr* bits.
	Attributes uint32

	// ReparseTag is the reparse tag of a reparse point seen in a
	// listing, such as [ReparseTagSymlink]; otherwise 0.
	ReparseTag uint32

	// CreationTime, LastAccessTime, LastWriteTime and ChangeTime are the
	// four file times. ChangeTime covers metadata changes too.
	CreationTime   time.Time
	LastAccessTime time.Time
	LastWriteTime  time.Time
	ChangeTime     time.Time

	// EndOfFile is the file size and AllocationSize the space it takes,
	// in bytes.
	EndOfFile      int64
	AllocationSize int64

	// raw times, for Version.
	lastWrite, change wire.FileTime
}

// fileInfo implements [io/fs.FileInfo], [github.com/BeatGlow/fs.IdentityInfo]
// and [github.com/BeatGlow/fs.TypedFileInfo].
type fileInfo struct {
	name string
	mode gofs.FileMode
	attr Attr
}

var (
	_ fs.IdentityInfo  = (*fileInfo)(nil)
	_ fs.TypedFileInfo = (*fileInfo)(nil)
)

func newInfo(name string, t *wire.FileTimes, fileID uint64, reparseTag, serial uint32) *fileInfo {
	return &fileInfo{
		name: name,
		mode: modeOf(t.Attributes, reparseTag),
		attr: Attr{
			FileID:         fileID,
			VolumeSerial:   serial,
			Attributes:     t.Attributes,
			ReparseTag:     reparseTag,
			CreationTime:   t.CreationTime.Time(),
			LastAccessTime: t.LastAccessTime.Time(),
			LastWriteTime:  t.LastWriteTime.Time(),
			ChangeTime:     t.ChangeTime.Time(),
			EndOfFile:      t.EndOfFile,
			AllocationSize: t.AllocationSize,
			lastWrite:      t.LastWriteTime,
			change:         t.ChangeTime,
		},
	}
}

func infoOf(name string, i *client.Info, serial uint32) *fileInfo {
	return newInfo(name, &i.FileTimes, i.FileID, i.ReparseTag, serial)
}

// modeOf maps attributes to a mode: read-only permission bits, a
// directory bit, and the symlink bit for IO_REPARSE_TAG_SYMLINK.
func modeOf(attrs, reparseTag uint32) gofs.FileMode {
	switch {
	case attrs&wire.AttrReparsePoint != 0 && reparseTag == wire.ReparseTagSymlink:
		return gofs.ModeSymlink | 0o444
	case attrs&wire.AttrDirectory != 0:
		return gofs.ModeDir | 0o555
	}
	return 0o444
}

func (fi *fileInfo) Name() string        { return fi.name }
func (fi *fileInfo) Size() int64         { return fi.attr.EndOfFile }
func (fi *fileInfo) ModTime() time.Time  { return fi.attr.LastWriteTime }
func (fi *fileInfo) Mode() gofs.FileMode { return fi.mode }
func (fi *fileInfo) IsDir() bool         { return fi.mode.IsDir() }

// Sys returns a copy of the [*Attr].
func (fi *fileInfo) Sys() any {
	a := fi.attr
	return &a
}

// Prefixes of the FileID and Version tokens. Changing the Version layout
// needs a new prefix, so tokens stored by an older release never match.
const (
	fileIDPrefix  = kind + ":"
	versionPrefix = kind + "1:"
)

// FileID returns "smb:<volume serial>:<file id>" in hex, or "" when the
// server reports file id 0.
func (fi *fileInfo) FileID() string {
	if fi.attr.FileID == 0 {
		return ""
	}
	b := []byte(fileIDPrefix)
	b = strconv.AppendUint(b, uint64(fi.attr.VolumeSerial), 16)
	b = append(b, ':')
	b = strconv.AppendUint(b, fi.attr.FileID, 16)
	return string(b)
}

// Version returns "smb1:<LastWriteTime>:<ChangeTime>:<EndOfFile>" with the
// raw FILETIME values, so any write, metadata change or size change gives
// a new token.
func (fi *fileInfo) Version() string {
	b := []byte(versionPrefix)
	b = strconv.AppendUint(b, uint64(fi.attr.lastWrite), 10)
	b = append(b, ':')
	b = strconv.AppendUint(b, uint64(fi.attr.change), 10)
	b = append(b, ':')
	b = strconv.AppendInt(b, fi.attr.EndOfFile, 10)
	return string(b)
}

// FSType returns "smb".
func (fi *fileInfo) FSType() string { return kind }

func (fi *fileInfo) String() string { return fs.FormatFileInfo(fi) }

// dirEntry adapts a fileInfo to [io/fs.DirEntry].
type dirEntry struct{ info *fileInfo }

func (e dirEntry) Name() string                 { return e.info.name }
func (e dirEntry) IsDir() bool                  { return e.info.IsDir() }
func (e dirEntry) Type() gofs.FileMode          { return e.info.mode.Type() }
func (e dirEntry) Info() (gofs.FileInfo, error) { return e.info, nil }
func (e dirEntry) String() string               { return fs.FormatDirEntry(e) }
