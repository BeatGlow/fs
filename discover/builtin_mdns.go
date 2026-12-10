package discover

import (
	"personal/fs/discover/internal/mdns"
	"personal/fs/discover/internal/registry"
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
