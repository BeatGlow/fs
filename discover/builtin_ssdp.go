package discover

import (
	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/discover/internal/ssdp"
)

func init() {
	registerBackend(registry.SSDP, func(c backendConfig) registry.Backend {
		b, err := ssdp.New(ssdp.Options{
			Notify:            true,
			SearchInterval:    c.ScanInterval,
			Interfaces:        c.Interfaces,
			VirtualInterfaces: c.VirtualInterfaces,
			Log:               c.Logger,
		})
		return orFailed(registry.SSDP, b, err)
	})
}
