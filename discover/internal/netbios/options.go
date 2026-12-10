// Package netbios is the NetBIOS name service backend. It sends NODE STATUS
// requests (RFC 1002 section 4.2.17) for the name "*" to the broadcast
// address of each IPv4 interface from an ephemeral UDP port, then asks each
// responder again by unicast before believing it. A host with an active
// unique <20> name (the file server service) is reported as an SMB server
// named after that name, in the workgroup named by its group <00> name.
//
// The backend only asks questions. It never registers, defends, queries
// or releases names, and it never answers anyone.
package netbios

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
)

// Options configures a Backend. The zero value selects the defaults.
type Options struct {
	// Interfaces limits the system sockets to the named interfaces. Default:
	// every interface that is up, broadcast-capable and not loopback.
	Interfaces []string

	// Hosts are extra IPv4 addresses to ask by unicast in every round, for
	// networks that drop broadcasts. Default none.
	Hosts []netip.Addr

	// SearchInterval is the time between rounds. Default 2m; a negative
	// value runs one round.
	SearchInterval time.Duration

	// TTL is how long an announcement lives without a refresh. NetBIOS
	// carries no lifetime, so this is ours. Default 10m; negative means
	// announcements never expire.
	TTL time.Duration

	// MaxPacket is the largest datagram read, in bytes. Default 8192.
	MaxPacket int

	// MaxHosts bounds the hosts kept and the follow-ups outstanding.
	// Default 4096.
	MaxHosts int

	// PacketsPerSecond is the per-source packet budget. Default 100.
	PacketsPerSecond int

	// Endpoints replaces the system sockets, for tests and custom
	// transports. It is called once by Run.
	Endpoints func(ctx context.Context) ([]Endpoint, error)

	// Now replaces time.Now.
	Now func() time.Time

	// Log receives debug messages. A nil Logger (the zero value) logs nothing.
	Log logx.Logger
}

// Default option values.
const (
	defaultInterval  = 2 * time.Minute
	defaultTTL       = 10 * time.Minute
	defaultMaxPacket = 8192
	defaultMaxHosts  = 4096
	defaultRate      = 100
)

var errNoEndpoints = errors.New("netbios: no usable network interface")

// resolved returns o with defaults applied, or an error for invalid values.
func (o Options) resolved() (Options, error) {
	for _, h := range o.Hosts {
		if !h.Is4() || h.IsMulticast() || h.IsUnspecified() {
			return o, errors.New("netbios: host " + h.String() + " is not a unicast IPv4 address")
		}
	}
	if o.SearchInterval == 0 {
		o.SearchInterval = defaultInterval
	}
	if o.TTL == 0 {
		o.TTL = defaultTTL
	}
	o.MaxPacket = orInt(o.MaxPacket, defaultMaxPacket)
	o.MaxHosts = orInt(o.MaxHosts, defaultMaxHosts)
	o.PacketsPerSecond = orInt(o.PacketsPerSecond, defaultRate)
	if o.Now == nil {
		o.Now = time.Now
	}
	return o, nil
}

func orInt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}
