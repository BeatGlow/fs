package discover

import (
	"context"

	"github.com/BeatGlow/fs/discover/internal/registry"
)

// failedBackend reports a backend that could not be created, so the error
// surfaces from Run like any other backend failure.
type failedBackend struct {
	src registry.Source
	err error
}

func (b failedBackend) Source() registry.Source { return b.src }

func (b failedBackend) Run(context.Context, func(registry.Announcement)) error { return b.err }

// orFailed returns b, or a failedBackend when err is not nil.
func orFailed[B registry.Backend](src registry.Source, b B, err error) registry.Backend {
	if err != nil {
		return failedBackend{src: src, err: err}
	}
	return b
}
