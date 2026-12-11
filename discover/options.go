package discover

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover/internal/registry"
)

// optionKind is the kind name under which discover options are recorded in
// an [fs.OpenConfig]. discover is not opened by URL, so no opener is
// registered for it.
const optionKind = "discover"

// Source names a discovery backend.
type Source string

// Discovery sources.
const (
	// MDNS is multicast DNS service discovery (Bonjour, Avahi).
	MDNS Source = Source(registry.MDNS)

	// SSDP is the UPnP Simple Service Discovery Protocol.
	SSDP Source = Source(registry.SSDP)

	// WSD is WS-Discovery, used by Windows hosts.
	WSD Source = Source(registry.WSD)

	// NetBIOS is NetBIOS name service browsing.
	NetBIOS Source = Source(registry.NetBIOS)
)

// Defaults and limits for [Options].
const (
	DefaultScanInterval = 30 * time.Second
	DefaultMaxTTL       = 2 * time.Hour
	DefaultMaxServers   = 1024

	minScanInterval = time.Second
	maxScanInterval = time.Hour
	maxMaxServers   = 65536
)

// Options configures [Open], [Servers] and [Scan]. The zero value selects the
// defaults. Set it with the With* functions, which are [fs.OpenOption] values.
// discover is not opened from a URL, so no field has a query parameter.
type Options struct {
	// Sources lists the discovery backends to run. Default: every
	// backend this build includes.
	Sources []Source

	// Kinds limits discovery to these file system kinds, for example
	// "nfs" or "smb". Default: all kinds.
	Kinds []string

	// Interfaces names the network interfaces to use, for example "en0".
	// Default: every interface that is up, multicast-capable, not loopback
	// and not virtual (see VirtualInterfaces).
	Interfaces []string

	// VirtualInterfaces includes the interfaces that look virtual:
	// point-to-point links, VPN tunnels, and container and VM bridges. By
	// default they are skipped, so queries stay off a VPN and don't find
	// containers. Interfaces named in Interfaces are always used. Default
	// false.
	VirtualInterfaces bool

	// ScanInterval is the longest delay between the queries a backend
	// repeats while it cannot listen for announcements. Default 30s;
	// limits 1s to 1h.
	ScanInterval time.Duration

	// MinTTL raises the lifetime of every observation to at least this
	// long. Default 0 (no floor).
	MinTTL time.Duration

	// MaxTTL caps the lifetime of every observation. Default 2h. It must
	// not be below MinTTL.
	MaxTTL time.Duration

	// MaxServers bounds the servers held; further ones are ignored until
	// others expire. Default 1024; limit 65536.
	MaxServers int

	// DiscoveredCredentials passes the [fs.WithCredentials] provider given
	// to discover on to the servers it finds. Default false: discovered
	// servers open without a provider, so they get no credentials and a
	// server that insists on a login fails.
	//
	// Any machine on the network can announce a server, so enabling this
	// hands the provider to hosts nobody has vetted. Every request the
	// provider then sees carries CredentialRequest.Name (the advertised
	// name) and CredentialRequest.Source ("mdns", "netbios", "wsd" or
	// "ssdp"; the mechanism that announced the server). A provider must
	// check [Source] and Addr, and answer only for servers it already
	// trusts, never with a blanket secret.
	DiscoveredCredentials bool

	// OpenOptions are passed to [fs.Open] for every server, after the
	// logger, root CAs and fingerprint pins discover inherited. An option
	// meant for another kind than the server's is left out for that server,
	// so [WithOpenOptions](nfs.WithReadAhead(8)) affects only NFS servers.
	//
	// OpenOptions must not carry [fs.WithCredentials]: discover refuses it,
	// because it would replace the provider discover wraps (the
	// DiscoveredCredentials gate, the Name and [Source] of each request and
	// the trust decisions). Give [fs.WithCredentials] to discover itself and
	// set DiscoveredCredentials. It must not carry [fs.WithAddress] either:
	// discover sets the address of each server, and a shared one would
	// send every server to the same machine.
	OpenOptions []fs.OpenOption

	// backends replaces the registered backends in tests.
	backends []registry.Backend
}

// resolved returns o with defaults applied, or an error for an invalid value.
func (o Options) resolved() (Options, error) {
	if len(o.Sources) == 0 {
		o.Sources = registeredSources()
	}
	for _, s := range o.Sources {
		if len(o.backends) == 0 && !hasFactory(registry.Source(s)) {
			return o, fmt.Errorf("discover: source %q is not available", s)
		}
	}
	o.Sources = slices.Compact(slices.Sorted(slices.Values(o.Sources)))
	for i, k := range o.Kinds {
		o.Kinds[i] = strings.ToLower(k)
	}
	if o.ScanInterval == 0 {
		o.ScanInterval = DefaultScanInterval
	}
	if o.ScanInterval < minScanInterval || o.ScanInterval > maxScanInterval {
		return o, fmt.Errorf("discover: scan interval %v outside %v to %v", o.ScanInterval, minScanInterval, maxScanInterval)
	}
	if o.MaxTTL == 0 {
		o.MaxTTL = max(DefaultMaxTTL, o.MinTTL)
	}
	if o.MinTTL < 0 || o.MaxTTL < o.MinTTL {
		return o, errors.New("discover: TTL limits need 0 <= min <= max")
	}
	for _, oo := range o.OpenOptions {
		if oo == nil {
			continue
		}
		if touchesCredentials(oo) {
			return o, errors.New("discover: OpenOptions must not carry fs.WithCredentials, which would replace the provider discover wraps; " +
				"pass fs.WithCredentials to discover itself and set WithDiscoveredCredentials")
		}
		if touchesAddress(oo) {
			return o, errors.New("discover: OpenOptions must not carry fs.WithAddress: discover sets the address of each server itself")
		}
	}
	if o.MaxServers == 0 {
		o.MaxServers = DefaultMaxServers
	}
	if o.MaxServers < 0 || o.MaxServers > maxMaxServers {
		return o, fmt.Errorf("discover: max servers %d outside 1 to %d", o.MaxServers, maxMaxServers)
	}
	return o, nil
}

// credentialsSentinel marks an OpenConfig preset in touchesCredentials.
var credentialsSentinel fs.CredentialsProvider = &sentinelProvider{}

// sentinelProvider is a comparable CredentialsProvider that answers nothing.
type sentinelProvider struct{ _ byte }

func (*sentinelProvider) Credentials(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
	return fs.Credentials{}, fs.ErrNoCredentials
}

// touchesCredentials reports whether o sets the credentials provider, to
// any value including nil.
func touchesCredentials(o fs.OpenOption) bool {
	c := fs.OpenConfig{Credentials: credentialsSentinel}
	o.ApplyOpen(&c)
	return c.Credentials != credentialsSentinel
}

// addressSentinels mark OpenConfig presets in touchesAddress. Two values, so
// an option that sets one of them is still caught by the other.
var addressSentinels = [...]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}

// touchesAddress reports whether o sets the address to dial, to any value
// including the zero Addr.
func touchesAddress(o fs.OpenOption) bool {
	for _, sentinel := range addressSentinels {
		c := fs.OpenConfig{}
		fs.WithAddress(sentinel).ApplyOpen(&c)
		o.ApplyOpen(&c)
		if c.Address() != sentinel {
			return true
		}
	}
	return false
}

// Option configures discovery. It implements [fs.OpenOption], so it is passed
// to [Open], [Servers] and [Scan] next to [fs.WithCredentials] and
// [fs.WithLogger]. The defaults apply first, then the options in the order
// given.
type Option func(*Options)

// ApplyOpen implements [fs.OpenOption]. A nil Option does nothing.
func (o Option) ApplyOpen(c *fs.OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, optionKind)
}

var _ fs.OpenOption = Option(nil)

// WithSources sets Options.Sources.
func WithSources(sources ...Source) Option {
	return func(o *Options) { o.Sources = slices.Clone(sources) }
}

// WithKinds sets Options.Kinds.
func WithKinds(kinds ...string) Option {
	return func(o *Options) { o.Kinds = slices.Clone(kinds) }
}

// WithInterfaces sets Options.Interfaces.
func WithInterfaces(names ...string) Option {
	return func(o *Options) { o.Interfaces = slices.Clone(names) }
}

// WithVirtualInterfaces sets Options.VirtualInterfaces to true.
func WithVirtualInterfaces() Option {
	return func(o *Options) { o.VirtualInterfaces = true }
}

// WithScanInterval sets Options.ScanInterval.
func WithScanInterval(d time.Duration) Option {
	return func(o *Options) { o.ScanInterval = d }
}

// WithTTLLimits sets Options.MinTTL and Options.MaxTTL. A zero argument
// leaves that field as it was.
func WithTTLLimits(minTTL, maxTTL time.Duration) Option {
	return func(o *Options) {
		if minTTL != 0 {
			o.MinTTL = minTTL
		}
		if maxTTL != 0 {
			o.MaxTTL = maxTTL
		}
	}
}

// WithMaxServers sets Options.MaxServers.
func WithMaxServers(n int) Option {
	return func(o *Options) { o.MaxServers = n }
}

// WithDiscoveredCredentials sets Options.DiscoveredCredentials: the
// [fs.WithCredentials] provider also serves the discovered servers. The
// provider must check CredentialRequest.Source and Addr before it answers.
func WithDiscoveredCredentials() Option {
	return func(o *Options) { o.DiscoveredCredentials = true }
}

// WithOpenOptions appends to Options.OpenOptions.
func WithOpenOptions(opts ...fs.OpenOption) Option {
	return func(o *Options) { o.OpenOptions = append(o.OpenOptions, opts...) }
}

// withBackends replaces the registered backends; for tests.
func withBackends(b ...registry.Backend) Option {
	return func(o *Options) { o.backends = append(o.backends, b...) }
}

// settings applies opts to a new OpenConfig for discover and returns the
// resolved [Options] with the config, which carries the credentials and logger
// the servers inherit. Options of other kinds are an error.
func settings(opts []fs.OpenOption) (Options, *fs.OpenConfig, error) {
	cfg, err := fs.NewOpenConfig(optionKind, opts...)
	if err != nil {
		return Options{}, nil, err
	}
	var o Options
	for _, v := range cfg.ProtocolOptions(optionKind) {
		if f, ok := v.(Option); ok {
			f(&o)
		}
	}
	o, err = o.resolved()
	return o, cfg, err
}
