package discover

import (
	"github.com/beatglow/fs/discover/internal/registry"
	"github.com/beatglow/fs/discover/internal/wsd"
)

func init() {
	registerBackend(registry.WSD, func(c backendConfig) registry.Backend {
		b, err := wsd.New(wsd.Options{
			Notify:         true,
			SearchInterval: c.ScanInterval,
			Interfaces:     c.Interfaces,
			Log:            c.Logger,
		})
		return orFailed(registry.WSD, b, err)
	})
}
