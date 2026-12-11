package fs

import (
	"context"
	"errors"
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
	p, err := localPath(runtime.GOOS, u.Path)
	if err != nil {
		return nil, fmt.Errorf("fs: file URI %q: %w", u.Redacted(), err)
	}
	r, err := OpenRoot(p)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// openMemory handles memory:// (fresh empty FS) and memory://name (shared
// named instance, created empty on first use unless set by [RegisterMemory]).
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

// localPath converts the path of a file URI to a native path for goos.
// On Windows only "/X:/dir" forms are accepted: UNC paths ("//host/share",
// "\\\\host\\share"), rooted paths without a drive and a bare drive "X:" are
// rejected. Elsewhere the path is used as is.
func localPath(goos, p string) (string, error) {
	if p == "" {
		return "", errors.New("no path")
	}
	if goos != "windows" {
		return filepath.FromSlash(p), nil
	}
	if strings.HasPrefix(p, "//") || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `/\`) || strings.HasPrefix(p, `\/`) {
		return "", errors.New("UNC paths are not supported")
	}
	if len(p) >= 3 && p[0] == '/' && isDriveLetter(p[1]) && p[2] == ':' {
		p = p[1:]
	}
	if len(p) < 3 || !isDriveLetter(p[0]) || p[1] != ':' || (p[2] != '/' && p[2] != '\\') {
		return "", errors.New("path must be absolute with a drive letter, as in file:///C:/dir")
	}
	if strings.ContainsRune(p[2:], ':') {
		return "", errors.New("invalid ':' in path")
	}
	return strings.ReplaceAll(p, "/", `\`), nil
}

func isDriveLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
