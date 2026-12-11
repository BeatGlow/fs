package netx

import (
	"net"
	"testing"
)

func TestIsVirtual(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		flags net.Flags
		want  bool
	}{
		{"en0", 0, false},
		{"eth0", 0, false},
		{"wlan0", 0, false},
		{"enp3s0", 0, false},
		{"wlp2s0", 0, false},
		{"Ethernet", 0, false},
		{"Wi-Fi", 0, false},
		{"utun3", 0, true},
		{"tun0", 0, true},
		{"tap0", 0, true},
		{"wg0", 0, true},
		{"ppp0", 0, true},
		{"ipsec0", 0, true},
		{"gif0", 0, true},
		{"stf0", 0, true},
		{"zt5u4abcde", 0, true},
		{"tailscale0", 0, true},
		{"ham0", 0, true},
		{"docker0", 0, true},
		{"br-1a2b", 0, true},
		{"veth12ab", 0, true},
		{"virbr0", 0, true},
		{"vmnet8", 0, true},
		{"vboxnet0", 0, true},
		{"cni0", 0, true},
		{"flannel.1", 0, true},
		{"cali1234", 0, true},
		{"vxlan0", 0, true},
		{"lxcbr0", 0, true},
		{"lxdbr0", 0, true},
		{"podman0", 0, true},
		{"bridge0", 0, true},
		{"awdl0", 0, true},
		{"llw0", 0, true},
		{"vEthernet (WSL)", 0, true},
		{"VirtualBox Host-Only Network", 0, true},
		{"VMware Network Adapter VMnet1", 0, true},
		{"Hyper-V Virtual Ethernet Adapter", 0, true},
		{"TAP-Windows Adapter V9", 0, true},
		{"WireGuard Tunnel", 0, true},
		{"Tailscale", 0, true},
		{"ZeroTier One [abc]", 0, true},
		{"Ethernet 2", net.FlagPointToPoint, true},
		{"Ethernet 2", net.FlagUp | net.FlagMulticast, false},
		{"TUN0", 0, false}, // prefixes are case-sensitive
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsVirtual(tt.name, tt.flags); got != tt.want {
				t.Errorf("IsVirtual(%q, %v) = %v, want %v", tt.name, tt.flags, got, tt.want)
			}
		})
	}
}
