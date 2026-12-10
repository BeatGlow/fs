// Package wsd is the WS-Discovery backend. It sends Probe messages from
// ephemeral ports, optionally listens for Hello and Bye announcements on
// port 3702, and reports Windows computers (the pub:Computer type) as SMB
// servers. The computer name and workgroup or domain come from a
// WS-Transfer Get of the device metadata, sent only to the host that
// announced itself.
//
// Everything received is untrusted. The package never answers probes and
// never announces anything.
package wsd

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
)

// Options configures a Backend. The zero value selects the defaults.
type Options struct {
	// Types are the Types lists of the Probe messages sent, one probe per
	// entry, each a space-separated list of QNames using the prefixes wsdp
	// and pub. Default: one probe for "wsdp:Device". Samba wsdd answers only that exact
	// list; Windows hosts answer it too, and their matches name pub:Computer,
	// which is what the backend keeps.
	Types []string

	// NoLegacy turns off the second probe in the WS-Discovery 2005/04
	// dialect that older Windows and Samba wsdd hosts answer. Default false.
	NoLegacy bool

	// Notify turns on listening for Hello and Bye on port 3702. Binding can
	// fail; the backend then relies on periodic probes. Default false.
	Notify bool

	// SearchInterval is the time between probe rounds. Default 2m; a
	// negative value probes once.
	SearchInterval time.Duration

	// TTL is how long an announcement lives without a refresh. WS-Discovery
	// carries no lifetime, so this is ours. Default 10m; negative means
	// announcements never expire.
	TTL time.Duration

	// Interfaces limits the system sockets to the named interfaces. Default:
	// every interface that is up, multicast-capable and not loopback.
	Interfaces []string

	// NoIPv4 turns off IPv4 sockets. Default false.
	NoIPv4 bool

	// NoIPv6 turns off IPv6 sockets. Default false.
	NoIPv6 bool

	// MaxPacket is the largest datagram read, in bytes. Default 16384.
	MaxPacket int

	// MaxHosts bounds the hosts kept and being fetched. Default 1024.
	MaxHosts int

	// MaxFetches bounds concurrent metadata fetches. Default 8.
	MaxFetches int

	// FetchTimeout bounds one metadata fetch. Default 3s.
	FetchTimeout time.Duration

	// MaxMetadata bounds a metadata document, in bytes. Default 256 KiB.
	MaxMetadata int64

	// FailTTL is how long a failed fetch is remembered. Default 60s.
	FailTTL time.Duration

	// PacketsPerSecond is the per-source packet budget. Default 100.
	PacketsPerSecond int

	// Endpoints replaces the system sockets, for tests and custom
	// transports. It is called once by Run.
	Endpoints func(ctx context.Context) ([]Endpoint, error)

	// Client sends the metadata requests. Default: a client with no proxy
	// and no redirects.
	Client *httpx.Client

	// Now replaces time.Now.
	Now func() time.Time

	// Log receives debug messages. A nil Logger (the zero value) logs nothing.
	Log logx.Logger
}

// Default option values.
const (
	defaultInterval    = 2 * time.Minute
	defaultTTL         = 10 * time.Minute
	defaultMaxPacket   = 16384
	defaultMaxHosts    = 1024
	defaultMaxFetches  = 8
	defaultFetchTO     = 3 * time.Second
	defaultMaxMetadata = 256 << 10
	defaultFailTTL     = 60 * time.Second
	defaultRate        = 100
	defaultTypes       = "wsdp:Device"
	maxTypesLen        = 256
)

var errNoEndpoints = errors.New("wsd: no usable network interface")

// resolved returns o with defaults applied, or an error for invalid values.
func (o Options) resolved() (Options, error) {
	if len(o.Types) == 0 {
		o.Types = []string{defaultTypes}
	}
	for _, t := range o.Types {
		if err := checkTypes(t); err != nil {
			return o, err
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
	o.MaxFetches = orInt(o.MaxFetches, defaultMaxFetches)
	o.PacketsPerSecond = orInt(o.PacketsPerSecond, defaultRate)
	if o.FetchTimeout <= 0 {
		o.FetchTimeout = defaultFetchTO
	}
	if o.MaxMetadata <= 0 {
		o.MaxMetadata = defaultMaxMetadata
	}
	if o.FailTTL <= 0 {
		o.FailTTL = defaultFailTTL
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o, nil
}

// checkTypes accepts only space-separated prefix:name words, so a Types
// value cannot inject markup.
func checkTypes(t string) error {
	words := strings.Fields(t)
	if len(words) == 0 || len(t) > maxTypesLen {
		return errors.New("wsd: invalid probe types " + quote(t))
	}
	for _, w := range words {
		p, n, ok := strings.Cut(w, ":")
		if !ok || !isNCName(p) || !isNCName(n) {
			return errors.New("wsd: invalid probe type " + quote(w))
		}
	}
	return nil
}

func isNCName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || i > 0 && (c >= '0' && c <= '9' || c == '-' || c == '.')
		if !ok {
			return false
		}
	}
	return true
}

func quote(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return "\"" + strings.Map(func(r rune) rune {
		if r < ' ' || r == '"' {
			return '?'
		}
		return r
	}, s) + "\""
}

func orInt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}
