package fs

// TypedFileInfo is a FileInfo that also reports the Type of the file system
// that actually serves the file. For composite file systems such as Union
// and Mount this is the type of the underlying layer or mounted FS, not
// "union" or the base type.
type TypedFileInfo interface {
	FileInfo
	// FSType reports the Type of the file system that holds the file.
	FSType() string
}

// TypedStatFS is implemented by file systems that can resolve which
// underlying file system serves a path, typically composite ones.
type TypedStatFS interface {
	FS
	// StatTyped is like Stat but also reports the serving file system's Type.
	StatTyped(name string) (TypedFileInfo, error)
}

// StatTyped is a variant of Stat that also reports the Type of the file
// system serving name. If f implements TypedStatFS its StatTyped method is
// used; otherwise the result of Stat is tagged with f.Type().
func StatTyped(f FS, name string) (TypedFileInfo, error) {
	if tf, ok := f.(TypedStatFS); ok {
		return tf.StatTyped(name)
	}
	fi, err := Stat(f, name)
	if err != nil {
		return nil, err
	}
	return WithFSType(fi, f.Type()), nil
}

// WithFSType tags fi with the file system type kind. If fi already is a
// TypedFileInfo reporting kind it is returned unchanged.
func WithFSType(fi FileInfo, kind string) TypedFileInfo {
	if tfi, ok := fi.(TypedFileInfo); ok && tfi.FSType() == kind {
		return tfi
	}
	if ifi, ok := fi.(IdentityInfo); ok {
		return typedIdentityInfo{typedFileInfo: typedFileInfo{FileInfo: fi, kind: kind}, id: ifi}
	}
	return typedFileInfo{FileInfo: fi, kind: kind}
}

// typedIdentityInfo keeps the IdentityInfo methods visible after tagging.
type typedIdentityInfo struct {
	typedFileInfo
	id IdentityInfo
}

func (t typedIdentityInfo) FileID() string  { return t.id.FileID() }
func (t typedIdentityInfo) Version() string { return t.id.Version() }

type typedFileInfo struct {
	FileInfo
	kind string
}

func (t typedFileInfo) FSType() string { return t.kind }
