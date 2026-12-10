package discover

import (
	"personal/fs/discover/internal/registry"
	"personal/fs/discover/internal/ssdp"
)

func init() {
	registerBackend(registry.SSDP, func(c backendConfig) registry.Backend {
		b, err := ssdp.New(ssdp.Options{
			Notify:         true,
			SearchInterval: c.ScanInterval,
			Interfaces:     c.Interfaces,
			Log:            c.Logger,
		})
		return orFailed(registry.SSDP, b, err)
	})
}
