package fs

import "strconv"

// IdentityInfo is implemented by [FileInfo] values that carry a stable file
// identity and a change token. Indexers use it to skip unchanged files and
// to recognise renames without reading file contents.
type IdentityInfo interface {
	FileInfo
	// FileID identifies the file within its file system, ideally across
	// renames (for example an inode number or NFS fileid). It is empty
	// when the file system has no such identity.
	FileID() string
	// Version changes whenever the file's content or metadata changes
	// (for example the NFSv4 change attribute or an HTTP ETag). It is
	// empty when the file system has no such token. Tokens are only
	// comparable within one server.
	Version() string
}

// FileID returns fi's stable identity and true, or "" and false when fi
// carries none.
func FileID(fi FileInfo) (string, bool) {
	if ifi, ok := fi.(IdentityInfo); ok {
		if id := ifi.FileID(); id != "" {
			return id, true
		}
	}
	return "", false
}

// Version returns a change token for fi. It uses the file system's own
// token when fi implements [IdentityInfo], and otherwise derives one from the
// size, mode and modification time, which misses changes that keep all
// three the same.
func Version(fi FileInfo) string {
	if ifi, ok := fi.(IdentityInfo); ok {
		if v := ifi.Version(); v != "" {
			return v
		}
	}
	// Build in a stack buffer (at most 2+13+3+13+3+7 bytes) so the only
	// allocation is the result string.
	var buf [64]byte
	b := append(buf[:0], "m:"...)
	b = strconv.AppendInt(b, fi.ModTime().UnixNano(), 36)
	b = append(b, ":s:"...)
	b = strconv.AppendInt(b, fi.Size(), 36)
	b = append(b, ":p:"...)
	b = strconv.AppendUint(b, uint64(fi.Mode()), 36)
	return string(b)
}
