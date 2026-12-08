package fs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// Opener opens a file system described by u. u.Scheme is the registered
// kind. cfg is never nil; it carries the options passed to Open.
type Opener func(ctx context.Context, u *url.URL, cfg *OpenConfig) (FS, error)

// OpenConfig holds the options passed to Open. Openers read it; callers
// set it through OpenOption values.
type OpenConfig struct {
	// Credentials supplies user names and secrets when the server asks
	// for them. Nil means only credentials in the URL, if any, are used.
	Credentials CredentialsProvider

	// Logger receives debug messages from the file system. Nil discards
	// them.
	Logger *slog.Logger

	protocol []protocolOption
}

type protocolOption struct {
	kinds []string
	value any
}

// AddProtocolOption records v as an option for the file system kinds
// listed. Protocol packages call it from the ApplyOpen method of their
// option type; their opener reads the values back with ProtocolOptions.
// Open fails if an option does not list the kind being opened.
func (c *OpenConfig) AddProtocolOption(v any, kinds ...string) {
	lower := make([]string, len(kinds))
	for i, k := range kinds {
		lower[i] = strings.ToLower(k)
	}
	c.protocol = append(c.protocol, protocolOption{kinds: lower, value: v})
}

// ProtocolOptions returns, in the order given to Open, the values added
// for kind with AddProtocolOption.
func (c *OpenConfig) ProtocolOptions(kind string) []any {
	kind = strings.ToLower(kind)
	var out []any
	for _, o := range c.protocol {
		if slices.Contains(o.kinds, kind) {
			out = append(out, o.value)
		}
	}
	return out
}

// OpenOption configures Open. The fs package provides WithCredentials and
// WithLogger; protocol packages provide options of their own (for example
// http.WithStatMissing) whose ApplyOpen calls AddProtocolOption.
type OpenOption interface {
	ApplyOpen(c *OpenConfig)
}

type openOptionFunc func(*OpenConfig)

func (f openOptionFunc) ApplyOpen(c *OpenConfig) { f(c) }

// WithCredentials makes Open pass p to the file system, which calls it
// when the server requires a login.
func WithCredentials(p CredentialsProvider) OpenOption {
	return openOptionFunc(func(c *OpenConfig) { c.Credentials = p })
}

// WithLogger makes Open pass l to the file system for debug messages.
func WithLogger(l *slog.Logger) OpenOption {
	return openOptionFunc(func(c *OpenConfig) { c.Logger = l })
}

// ErrOptionKind is returned by Open when a protocol option is given for a
// different kind of file system than the URI names, for example an http
// option with an nfs:// URI.
var ErrOptionKind = errors.New("fs: option does not apply to this file system kind")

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
		return nil, fmt.Errorf("fs: parse %q: %w", uri, err)
	}
	if u.Scheme == "" {
		return nil, fmt.Errorf("fs: %q has no scheme: %w", uri, ErrUnknownKind)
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
