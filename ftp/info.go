package ftp

import (
	gofs "io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/list"
)

// Attr is what the server said about a file. It is the Sys value of the
// [io/fs.FileInfo] values this package returns: use a type assertion to
// *Attr. Fields the server did not send are zero.
type Attr struct {
	// Facts holds every MLSD or MLST fact, names in lower case (RFC 3659
	// §7). It is nil when the entry came from LIST or from SIZE and MDTM.
	Facts map[string]string

	// Unique is the unique fact: the same value names the same object on
	// this server, so hard links share it.
	Unique string

	// Perm is the perm fact, such as "adfr" (RFC 3659 §7.5.5).
	Perm string

	// Owner and Group are the owner and group as listed.
	Owner string
	Group string

	// Mode holds Unix permission bits (UNIX.mode, or the permission column
	// of a LIST line), when HasMode is set.
	Mode    uint32
	HasMode bool

	// Target is the target of a symbolic link, when the listing gave it.
	Target string

	// ModRaw is the modification time as the server sent it.
	ModRaw string

	// Approx says the modification time came from a LIST line: its time
	// zone is unknown and was taken as UTC, and a year missing from the
	// line was guessed.
	Approx bool
}

// fileInfo implements [io/fs.FileInfo], [github.com/BeatGlow/fs.IdentityInfo]
// and [github.com/BeatGlow/fs.TypedFileInfo].
type fileInfo struct {
	name string
	mode gofs.FileMode
	e    list.Entry
}

var (
	_ fs.IdentityInfo  = (*fileInfo)(nil)
	_ fs.TypedFileInfo = (*fileInfo)(nil)
)

func newInfo(name string, e list.Entry) *fileInfo {
	return &fileInfo{name: name, mode: modeOf(e), e: e}
}

// modeOf maps a listed entry to an [io/fs.FileMode]. Permissions come from
// UNIX.mode or the LIST column; else from the perm fact, where r makes a
// file readable and e or l a directory; else a file is 0444 and a
// directory 0555. Nothing is ever writable through this package, but the
// bits are reported as the server gave them.
func modeOf(e list.Entry) gofs.FileMode {
	var m gofs.FileMode
	switch e.Type {
	case list.TypeDir:
		m = gofs.ModeDir
	case list.TypeLink:
		m = gofs.ModeSymlink
	case list.TypeOther:
		m = gofs.ModeIrregular
	}
	switch {
	case e.HasMode:
		m |= gofs.FileMode(e.Mode & 0o777)
		if e.Mode&0o4000 != 0 {
			m |= gofs.ModeSetuid
		}
		if e.Mode&0o2000 != 0 {
			m |= gofs.ModeSetgid
		}
		if e.Mode&0o1000 != 0 {
			m |= gofs.ModeSticky
		}
	case e.Perm != "" && e.Type == list.TypeDir:
		if strings.ContainsAny(strings.ToLower(e.Perm), "el") {
			m |= 0o555
		}
	case e.Perm != "":
		if strings.ContainsRune(strings.ToLower(e.Perm), 'r') {
			m |= 0o444
		}
	case e.Type == list.TypeDir:
		m |= 0o555
	default:
		m |= 0o444
	}
	return m
}

func (fi *fileInfo) Name() string        { return fi.name }
func (fi *fileInfo) Size() int64         { return fi.e.Size }
func (fi *fileInfo) ModTime() time.Time  { return fi.e.ModTime }
func (fi *fileInfo) Mode() gofs.FileMode { return fi.mode }
func (fi *fileInfo) IsDir() bool         { return fi.mode.IsDir() }

// hasSize reports whether the server reported the size.
func (fi *fileInfo) hasSize() bool { return fi.e.HasSize }

// Sys returns an [*Attr].
func (fi *fileInfo) Sys() any {
	return &Attr{
		Facts:   fi.e.FactMap(),
		Unique:  fi.e.Unique,
		Perm:    fi.e.Perm,
		Owner:   fi.e.Owner,
		Group:   fi.e.Group,
		Mode:    fi.e.Mode,
		HasMode: fi.e.HasMode,
		Target:  fi.e.Target,
		ModRaw:  fi.e.ModRaw,
		Approx:  fi.e.Approx,
	}
}

// FileID returns the unique fact of MLSD and MLST (RFC 3659 §7.5.2), or ""
// when the server sent none, as with LIST.
func (fi *fileInfo) FileID() string { return fi.e.Unique }

// Version returns a token built from the size and the modification time as
// the server sent it, with its full precision. Without MLSD the time often
// has only minutes, or only the day for older files, so an edit that keeps
// the size can go unnoticed. It is "" when the server reported neither.
func (fi *fileInfo) Version() string {
	if !fi.e.HasSize && fi.e.ModRaw == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("s")
	b.WriteString(strconv.FormatInt(fi.e.Size, 36))
	if fi.e.Approx {
		b.WriteString(".l")
	} else {
		b.WriteString(".m")
	}
	b.WriteString(fi.e.ModRaw)
	return b.String()
}

// FSType returns "ftp".
func (fi *fileInfo) FSType() string { return "ftp" }

func (fi *fileInfo) String() string { return fs.FormatFileInfo(fi) }

// dirEntry adapts a fileInfo to [io/fs.DirEntry].
type dirEntry struct{ info *fileInfo }

func (e dirEntry) Name() string                 { return e.info.name }
func (e dirEntry) IsDir() bool                  { return e.info.IsDir() }
func (e dirEntry) Type() gofs.FileMode          { return e.info.mode.Type() }
func (e dirEntry) Info() (gofs.FileInfo, error) { return e.info, nil }
func (e dirEntry) String() string               { return fs.FormatDirEntry(e) }
