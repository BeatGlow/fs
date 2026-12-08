package fs

import (
	iofs "io/fs"
)

// Sub returns an FS for the subtree of f rooted at dir. The Type of f is
// preserved unless f's own Sub method returns an FS.
func Sub(f FS, dir string) (FS, error) {
	sub, err := iofs.Sub(f, dir)
	if err != nil {
		return nil, err
	}
	return Wrap(f.Type(), sub), nil
}

// ReadFile reads the named file from f. See io/fs.ReadFile.
func ReadFile(f FS, name string) ([]byte, error) { return iofs.ReadFile(f, name) }

// ReadDir reads the named directory from f. See io/fs.ReadDir.
func ReadDir(f FS, name string) ([]DirEntry, error) { return iofs.ReadDir(f, name) }

// Stat returns file info for name in f. See io/fs.Stat.
func Stat(f FS, name string) (FileInfo, error) { return iofs.Stat(f, name) }

// Glob returns the names of all files in f matching pattern. See io/fs.Glob.
func Glob(f FS, pattern string) ([]string, error) { return iofs.Glob(f, pattern) }

// WalkDir walks the file tree rooted at root in f. See io/fs.WalkDir.
func WalkDir(f FS, root string, fn WalkDirFunc) error { return iofs.WalkDir(f, root, fn) }

// ValidPath reports whether name is a valid io/fs path.
func ValidPath(name string) bool { return iofs.ValidPath(name) }

// FileInfoToDirEntry returns a DirEntry that returns information from info.
func FileInfoToDirEntry(info FileInfo) DirEntry { return iofs.FileInfoToDirEntry(info) }

// FormatFileInfo returns a formatted version of info for human readability.
func FormatFileInfo(info FileInfo) string { return iofs.FormatFileInfo(info) }

// FormatDirEntry returns a formatted version of dir for human readability.
func FormatDirEntry(dir DirEntry) string { return iofs.FormatDirEntry(dir) }
