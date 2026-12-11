package discover

import (
	"github.com/BeatGlow/fs/discover/internal/mdns"
	"github.com/BeatGlow/fs/discover/internal/registry"
)

func init() {
	registerBackend(registry.MDNS, func(c backendConfig) registry.Backend {
		return mdns.New(mdns.Config{
			Interfaces:        c.Interfaces,
			VirtualInterfaces: c.VirtualInterfaces,
			Kinds:             c.Kinds,
			Continuous:        true,
			MaxInterval:       c.ScanInterval,
			Logger:            c.Logger,
		})
	})
}
