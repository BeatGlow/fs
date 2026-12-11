package ftptest

import (
	"io/fs"
	"sync"
	"testing/fstest"
)

// MutFS is a [fstest.MapFS] that a test may change while a [Server] serves
// it. Files already opened keep the data they were opened with.
type MutFS struct {
	mu sync.RWMutex
	m  fstest.MapFS
}

// NewMutFS returns a [MutFS] holding a copy of the entries of m.
func NewMutFS(m fstest.MapFS) *MutFS {
	c := make(fstest.MapFS, len(m))
	for k, v := range m {
		c[k] = v
	}
	return &MutFS{m: c}
}

// Set adds or replaces the file name.
func (f *MutFS) Set(name string, file *fstest.MapFile) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[name] = file
}

// Open implements [fs.FS].
func (f *MutFS) Open(name string) (fs.File, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.m.Open(name)
}
