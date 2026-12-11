package netx

import (
	"net"
	"strings"
)

// virtualPrefixes are the case-sensitive name prefixes of interfaces that are
// not a link to the local network.
var virtualPrefixes = []string{
	// Tunnels and VPNs.
	"tun", "tap", "utun", "wg", "ppp", "ipsec", "gif", "stf",
	"zt",        // ZeroTier
	"tailscale", // Tailscale
	"ham",       // Hamachi

	// Container and VM bridges.
	"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "cni", "flannel",
	"cali", "vxlan", "lxcbr", "lxdbr", "podman",
	"bridge", // macOS bridge0, also used for VM shares

	// Apple Wireless Direct Link and Low Latency WLAN.
	"awdl", "llw",
}

// virtualSubstrings are the case-insensitive parts of the friendly names
// that Windows gives to virtual adapters.
var virtualSubstrings = []string{
	"vethernet", "virtualbox", "vmware", "hyper-v", "tap-", "wireguard",
	"tailscale", "zerotier",
}

// IsVirtual reports whether an interface with this name and these flags looks
// virtual: a point-to-point link, a VPN or other tunnel, or a container or VM
// bridge. Discovery skips such interfaces unless the caller asks for them.
//
// The name lists are a heuristic. The operating system does not say which
// interfaces are virtual, so an unusual name can be misjudged either way; a
// caller can always name an interface to use it.
func IsVirtual(name string, flags net.Flags) bool {
	if flags&net.FlagPointToPoint != 0 {
		return true
	}
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	lower := strings.ToLower(name)
	for _, s := range virtualSubstrings {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}
