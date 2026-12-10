package discover

import (
	"slices"
	"sync"
	"time"

	"github.com/beatglow/fs/discover/internal/registry"
	"github.com/beatglow/fs/internal/logx"
)

// backendConfig is what discover tells a backend when it creates one.
type backendConfig struct {
	// Interfaces and Kinds are the user's filters; empty means no filter.
	Interfaces []string
	Kinds      []string

	// ScanInterval is the longest delay between repeated queries.
	ScanInterval time.Duration

	// Logger is the logger given to discover, disabled if none.
	Logger logx.Logger
}

// backendFactory creates the backend for one source.
type backendFactory func(backendConfig) registry.Backend

var (
	factoriesMu sync.RWMutex
	factories   = map[registry.Source]backendFactory{}
)

// registerBackend makes a backend available as a source. Each backend's
// file in this package calls it from init, so adding a backend is one new
// file here plus the backend package. It panics on a duplicate.
func registerBackend(src registry.Source, f backendFactory) {
	factoriesMu.Lock()
	defer factoriesMu.Unlock()
	if _, dup := factories[src]; dup {
		panic("discover: backend registered twice: " + string(src))
	}
	factories[src] = f
}

func hasFactory(src registry.Source) bool {
	factoriesMu.RLock()
	defer factoriesMu.RUnlock()
	_, ok := factories[src]
	return ok
}

func registeredSources() []Source {
	factoriesMu.RLock()
	defer factoriesMu.RUnlock()
	var out []Source
	for s := range factories {
		out = append(out, Source(s))
	}
	slices.Sort(out)
	return out
}

// newBackends creates the backends for o, or returns o's injected ones.
func newBackends(o Options, lg logx.Logger) []registry.Backend {
	if len(o.backends) > 0 {
		return o.backends
	}
	bc := backendConfig{Interfaces: o.Interfaces, Kinds: o.Kinds, ScanInterval: o.ScanInterval, Logger: lg}
	factoriesMu.RLock()
	defer factoriesMu.RUnlock()
	out := make([]registry.Backend, 0, len(o.Sources))
	for _, s := range o.Sources {
		if f := factories[registry.Source(s)]; f != nil {
			out = append(out, f(bc))
		}
	}
	return out
}
