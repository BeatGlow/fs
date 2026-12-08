package fs

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	memMu    sync.Mutex
	memNamed = map[string]*Memory{}
)

func init() {
	Register("file", openFile)
	Register("memory", openMemory)
}

// RegisterMemory publishes m under name so that Open(ctx, "memory://name")
// returns it. An existing instance under the same name is replaced. It panics
// if name is empty or m is nil.
func RegisterMemory(name string, m *Memory) {
	if name == "" || m == nil {
		panic("fs: RegisterMemory requires a name and non-nil Memory")
	}
	memMu.Lock()
	defer memMu.Unlock()
	memNamed[name] = m
}

// openFile handles file:///abs/path and file://localhost/abs/path.
func openFile(ctx context.Context, u *url.URL, _ *OpenConfig) (FS, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return nil, fmt.Errorf("fs: file URI %q: host %q is not supported (use file:///path)", u.Redacted(), u.Host)
	}
	p := u.Path
	if p == "" {
		return nil, fmt.Errorf("fs: file URI %q has no path", u.Redacted())
	}
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:] // file:///C:/dir
	}
	r, err := OpenRoot(filepath.FromSlash(p))
	if err != nil {
		return nil, err
	}
	return r, nil
}

// openMemory handles memory:// (fresh empty FS) and memory://name (shared
// named instance, created empty on first use unless set by RegisterMemory).
func openMemory(ctx context.Context, u *url.URL, _ *OpenConfig) (FS, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if u.Host == "" {
		return NewMemory(nil), nil
	}
	memMu.Lock()
	defer memMu.Unlock()
	m, ok := memNamed[u.Host]
	if !ok {
		m = NewMemory(nil)
		memNamed[u.Host] = m
	}
	return m, nil
}
