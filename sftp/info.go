package sftp

import (
	gofs "io/fs"
	"strconv"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// Attr holds the raw SFTP version 3 attributes of a file. It is the Sys
// value of the [io/fs.FileInfo] values this package returns: use a type
// assertion to *Attr. Fields the server did not send are zero.
type Attr struct {
	// UID and GID are the numeric owner and group. Names are not available
	// in protocol version 3.
	UID, GID uint32

	// Perm is the server's permissions word: permission bits plus, on most
	// servers, the file type bits of stat(2).
	Perm uint32

	// ATime and MTime are the access and modification times, with one
	// second resolution.
	ATime, MTime time.Time

	// Flags says which attributes the server sent.
	Flags uint32
}

// fileInfo implements fs.FileInfo, [github.com/BeatGlow/fs.IdentityInfo] and
// [github.com/BeatGlow/fs.TypedFileInfo].
type fileInfo struct {
	name  string
	size  int64
	mod   time.Time
	mode  gofs.FileMode
	attrs wire.Attrs
}

var (
	_ fs.IdentityInfo  = (*fileInfo)(nil)
	_ fs.TypedFileInfo = (*fileInfo)(nil)
)

func newInfo(name string, a wire.Attrs) *fileInfo {
	fi := &fileInfo{name: name, mode: modeOf(a), attrs: a}
	if a.HasSize() {
		fi.size = int64(min(a.Size, 1<<63-1)) //nolint:gosec // clamped
	}
	if a.HasTimes() {
		fi.mod = time.Unix(int64(a.MTime), 0)
	}
	return fi
}

// modeOf maps the permissions word to an fs.FileMode. Without a word the
// entry is a regular file that nobody can write.
func modeOf(a wire.Attrs) gofs.FileMode {
	if !a.HasPerm() {
		return 0o444
	}
	m := gofs.FileMode(a.Perm & 0o777)
	if a.Perm&0o4000 != 0 {
		m |= gofs.ModeSetuid
	}
	if a.Perm&0o2000 != 0 {
		m |= gofs.ModeSetgid
	}
	if a.Perm&0o1000 != 0 {
		m |= gofs.ModeSticky
	}
	switch a.Perm & wire.ModeTypeMask {
	case wire.ModeDir:
		m |= gofs.ModeDir
	case wire.ModeSymlink:
		m |= gofs.ModeSymlink
	case wire.ModeFIFO:
		m |= gofs.ModeNamedPipe
	case wire.ModeSocket:
		m |= gofs.ModeSocket
	case wire.ModeChar:
		m |= gofs.ModeDevice | gofs.ModeCharDevice
	case wire.ModeBlock:
		m |= gofs.ModeDevice
	case wire.ModeRegular, 0:
	default:
		m |= gofs.ModeIrregular
	}
	return m
}

func (fi *fileInfo) Name() string        { return fi.name }
func (fi *fileInfo) Size() int64         { return fi.size }
func (fi *fileInfo) ModTime() time.Time  { return fi.mod }
func (fi *fileInfo) Mode() gofs.FileMode { return fi.mode }
func (fi *fileInfo) IsDir() bool         { return fi.mode.IsDir() }

// Sys returns the raw attributes as [*Attr].
func (fi *fileInfo) Sys() any {
	a := &Attr{UID: fi.attrs.UID, GID: fi.attrs.GID, Perm: fi.attrs.Perm, Flags: fi.attrs.Flags}
	if fi.attrs.HasTimes() {
		a.ATime = time.Unix(int64(fi.attrs.ATime), 0)
		a.MTime = fi.mod
	}
	return a
}

// FileID returns "": version 3 has no stable file identifier, and a path is
// not an identity.
func (fi *fileInfo) FileID() string { return "" }

// Version returns a token built from the size, the modification time and
// the permissions word. The time has one second resolution, so an edit
// that keeps the size within the same second goes unnoticed.
func (fi *fileInfo) Version() string {
	var buf [64]byte
	b := append(buf[:0], "s"...)
	b = strconv.AppendInt(b, fi.size, 36)
	b = append(b, ".m"...)
	b = strconv.AppendInt(b, fi.mod.Unix(), 36)
	b = append(b, ".p"...)
	b = strconv.AppendUint(b, uint64(fi.attrs.Perm), 36)
	return string(b)
}

// FSType returns "sftp".
func (fi *fileInfo) FSType() string { return "sftp" }

func (fi *fileInfo) String() string { return fs.FormatFileInfo(fi) }

// dirEntry adapts a fileInfo to fs.DirEntry.
type dirEntry struct{ info *fileInfo }

func (e dirEntry) Name() string                 { return e.info.name }
func (e dirEntry) IsDir() bool                  { return e.info.IsDir() }
func (e dirEntry) Type() gofs.FileMode          { return e.info.mode.Type() }
func (e dirEntry) Info() (gofs.FileInfo, error) { return e.info, nil }
func (e dirEntry) String() string               { return fs.FormatDirEntry(e) }
