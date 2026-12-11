package ssdp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
)

// Options configures a [Backend]. The zero value selects the defaults.
type Options struct {
	// Targets are the search targets (ST) to look for, for example
	// "urn:schemas-upnp-org:device:MediaServer:1". Default: MediaServer
	// versions 1 and 2. Announcements whose ST or NT is not in the list are
	// ignored.
	Targets []string

	// MX is the MX header of M-SEARCH, in seconds. Default 2, clamped to 1..5.
	MX int

	// Notify turns on listening for NOTIFY alive and byebye announcements
	// on port 1900. Binding can fail (another process, no permission); the
	// backend then falls back to periodic searches alone. Default false.
	Notify bool

	// SearchInterval is the time between search rounds. Default 2m; a
	// negative value searches once.
	SearchInterval time.Duration

	// Interfaces limits the system sockets to the named interfaces. Default:
	// every interface that is up, multicast-capable, not loopback and not
	// virtual (see VirtualInterfaces).
	Interfaces []string

	// VirtualInterfaces includes interfaces that look virtual (point-to-point
	// links, VPN tunnels, container and VM bridges). Interfaces named in
	// Interfaces are used either way. Default false: they are skipped.
	VirtualInterfaces bool

	// NoIPv4 turns off IPv4 sockets. Default false.
	NoIPv4 bool

	// NoIPv6 turns off IPv6 sockets. Default false.
	NoIPv6 bool

	// MaxPacket is the largest datagram read, in bytes; longer datagrams
	// are cut and dropped. Default 4096.
	MaxPacket int

	// MaxDevices bounds the devices kept and being fetched. Default 1024.
	MaxDevices int

	// MaxFetches bounds concurrent description fetches. Default 8.
	MaxFetches int

	// DescTimeout bounds one description fetch. Default 3s.
	DescTimeout time.Duration

	// MaxDescription bounds a description document, in bytes. Default 256 KiB.
	MaxDescription int64

	// FailTTL is how long a failed fetch is remembered, so a broken device
	// is not fetched again at once. Default 60s.
	FailTTL time.Duration

	// PacketsPerSecond is the per-source packet budget. Default 100.
	PacketsPerSecond int

	// Endpoints replaces the system sockets, for tests and custom
	// transports. It is called once by Run.
	Endpoints func(ctx context.Context) ([]Endpoint, error)

	// Client fetches descriptions. Default: a client with no proxy and no
	// redirects.
	Client *httpx.Client

	// Now replaces [time.Now].
	Now func() time.Time

	// Log receives debug messages. A nil Logger (the zero value) logs nothing.
	Log logx.Logger
}

// Default option values.
const (
	defaultMX             = 2
	defaultSearchInterval = 2 * time.Minute
	defaultMaxPacket      = 4096
	defaultMaxDevices     = 1024
	defaultMaxFetches     = 8
	defaultDescTimeout    = 3 * time.Second
	defaultMaxDescription = 256 << 10
	defaultFailTTL        = 60 * time.Second
	defaultRate           = 100
	maxTargetLen          = 256
)

// defaultTargets are the search targets when Options.Targets is empty. UPnP
// Device Architecture has a device answer a search for any lower version of
// its type, so a search for MediaServer:1 also finds MediaServer:3 and :4
// devices, and a search for upnp:rootdevice is not needed (see the SSDP
// search rules in the UPnP Device Architecture, docs/upnp/README.md).
var defaultTargets = []string{
	"urn:schemas-upnp-org:device:MediaServer:1",
	"urn:schemas-upnp-org:device:MediaServer:2",
}

// errNoEndpoints is returned by Run when no socket could be opened.
var errNoEndpoints = errors.New("ssdp: no usable network interface")

// resolved returns o with defaults applied, or an error for invalid values.
func (o Options) resolved() (Options, error) {
	if len(o.Targets) == 0 {
		o.Targets = defaultTargets
	}
	for _, t := range o.Targets {
		if t == "" || len(t) > maxTargetLen || strings.ContainsAny(t, "\r\n\x00") {
			return o, fmt.Errorf("ssdp: invalid search target %q", t)
		}
	}
	if o.MX == 0 {
		o.MX = defaultMX
	}
	o.MX = min(max(o.MX, 1), 5)
	if o.SearchInterval == 0 {
		o.SearchInterval = defaultSearchInterval
	}
	o.MaxPacket = orInt(o.MaxPacket, defaultMaxPacket)
	o.MaxDevices = orInt(o.MaxDevices, defaultMaxDevices)
	o.MaxFetches = orInt(o.MaxFetches, defaultMaxFetches)
	o.PacketsPerSecond = orInt(o.PacketsPerSecond, defaultRate)
	if o.DescTimeout <= 0 {
		o.DescTimeout = defaultDescTimeout
	}
	if o.MaxDescription <= 0 {
		o.MaxDescription = defaultMaxDescription
	}
	if o.FailTTL <= 0 {
		o.FailTTL = defaultFailTTL
	}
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
