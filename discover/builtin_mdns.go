package discover

import (
	"github.com/beatglow/fs/discover/internal/mdns"
	"github.com/beatglow/fs/discover/internal/registry"
)

func init() {
	registerBackend(registry.MDNS, func(c backendConfig) registry.Backend {
		return mdns.New(mdns.Config{
			Interfaces:  c.Interfaces,
			Kinds:       c.Kinds,
			Continuous:  true,
			MaxInterval: c.ScanInterval,
			Logger:      c.Logger,
		})
	})
}
