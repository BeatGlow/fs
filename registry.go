package fs

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// Opener opens a file system described by u. u.Scheme is the registered
// kind. cfg is never nil; it carries the options passed to Open.
type Opener func(ctx context.Context, u *url.URL, cfg *OpenConfig) (FS, error)

// ErrUnknownKind is returned by Open when no Opener is registered for the
// URI scheme.
var ErrUnknownKind = errors.New("fs: unknown file system kind")

var (
	registryMu sync.RWMutex
	registry   = map[string]Opener{}
)

// Register makes a file system kind available to Open. kind is matched
// case-insensitively against the URI scheme. Register panics if opener is
// nil, kind is empty, or kind is already registered.
func Register(kind string, opener Opener) {
	if opener == nil {
		panic("fs: Register opener is nil")
	}
	kind = strings.ToLower(kind)
	if kind == "" {
		panic("fs: Register kind is empty")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, dup := registry[kind]; dup {
		panic("fs: Register called twice for kind " + kind)
	}
	registry[kind] = opener
}

// Kinds returns the sorted list of registered file system kinds.
func Kinds() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	kinds := make([]string, 0, len(registry))
	for k := range registry {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	return kinds
}

// Open opens the file system identified by uri, for example
// "file:///var/data" or "nfs://server/export/path", using the Opener
// registered for the URI scheme. Query parameters configure the file
// system (see each protocol's Options); opts supply what cannot appear in
// a URL, such as credentials, and override query parameters: defaults
// apply first, then the URL, then opts in order.
func Open(ctx context.Context, uri string, opts ...OpenOption) (FS, error) {
	u, err := url.Parse(uri)
	if err != nil {
		// Never echo uri: it may carry a password. url.Error.Err does not.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("fs: parse URI: %w", err)
	}
	if u.Scheme == "" {
		return nil, fmt.Errorf("fs: URI has no scheme: %w", ErrUnknownKind)
	}
	kind := strings.ToLower(u.Scheme)
	registryMu.RLock()
	opener, ok := registry[kind]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("fs: %q: %w", kind, ErrUnknownKind)
	}
	cfg := &OpenConfig{}
	for _, o := range opts {
		if o != nil {
			o.ApplyOpen(cfg)
		}
	}
	for _, po := range cfg.protocol {
		if !slices.Contains(po.kinds, kind) {
			return nil, fmt.Errorf("fs: %T for %v used with %q: %w", po.value, po.kinds, kind, ErrOptionKind)
		}
	}
	return opener(ctx, u, cfg)
}
