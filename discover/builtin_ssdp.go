package discover

import (
	"github.com/beatglow/fs/discover/internal/registry"
	"github.com/beatglow/fs/discover/internal/ssdp"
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
