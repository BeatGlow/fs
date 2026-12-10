package discover

import (
	"personal/fs/discover/internal/netbios"
	"personal/fs/discover/internal/registry"
)

func init() {
	registerBackend(registry.NetBIOS, func(c backendConfig) registry.Backend {
		b, err := netbios.New(netbios.Options{
			SearchInterval: c.ScanInterval,
			Interfaces:     c.Interfaces,
			Log:            c.Logger,
		})
		return orFailed(registry.NetBIOS, b, err)
	})
}
