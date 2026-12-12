package nfs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultPort        = "2049"
	DefaultDialTimeout = defaults.DialTimeout
	DefaultCallTimeout = defaults.CallTimeout

	// DefaultRetryTimeout is longer than [defaults.RetryTimeout] so that retries
	// outlast a restarted server's grace period, which lasts one lease time.
	DefaultRetryTimeout = 90 * time.Second
	DefaultMaxOpenFiles = defaults.MaxOpenFiles
	DefaultMaxInFlight  = 16
	DefaultMaxReadSize  = 1 << 20
	DefaultMaxReadFile  = defaults.MaxReadFile
)

// defaultVersions is the order in which [Dial] tries protocol versions.
var defaultVersions = []string{"4.2", "4.1", "4.0", "3"}

// Options configures [Dial]. A nil *Options and the zero value both select
// the defaults. Fields with a url tag can also be set from the query string
// of an nfs:// URL passed to fs.Open; the others only from Go code.
type Options struct {
	// Versions lists the protocol versions to try, most preferred first.
	// Valid entries are "4.2", "4.1", "4.0" and "3", each at most once. Dial
	// uses the first one the server supports. Default: 4.2, 4.1, 4.0, 3.
	// Query parameter: vers (comma-separated).
	Versions []string `url:"vers"`

	// UID is the user ID sent in AUTH_SYS credentials. If UID and GID are
	// both zero, the IDs of the current process are used (65534 where the
	// platform has none); to act as root, run as root. Ignored when
	// Anonymous is set. Query parameter: uid.
	UID uint32 `url:"uid"`

	// GID is the group ID sent in AUTH_SYS credentials; see UID for the
	// default. Query parameter: gid.
	GID uint32 `url:"gid"`

	// GIDs lists the supplementary group IDs sent in AUTH_SYS credentials,
	// at most 16. Default: none. Query parameter: gids (comma-separated).
	GIDs []uint32 `url:"gids"`

	// Anonymous sends AUTH_NONE instead of AUTH_SYS and ignores UID, GID
	// and GIDs. Default: false. Query parameter: anonymous.
	Anonymous bool `url:"anonymous"`

	// DialTimeout bounds establishing the TCP connection. Default: 10s.
	// Query parameter: dialtimeout (for example 5s).
	DialTimeout time.Duration `url:"dialtimeout"`

	// CallTimeout bounds each protocol call. Default: 30s. Query
	// parameter: timeout.
	CallTimeout time.Duration `url:"timeout"`

	// RetryTimeout bounds how long a call is retried while the server
	// answers that it is busy or in its grace period. Default: 90s. Query
	// parameter: retrytimeout.
	RetryTimeout time.Duration `url:"retrytimeout"`

	// MaxOpenFiles bounds the regular files open at once; further opens
	// wait for a slot. Default: 64. Query parameter: maxopen.
	MaxOpenFiles int `url:"maxopen"`

	// MaxInFlight bounds the RPC calls outstanding on the connection.
	// Default: 16. Query parameter: maxinflight.
	MaxInFlight int `url:"maxinflight"`

	// MaxReadSize caps the bytes requested by one READ, in bytes. The
	// server's own limit applies as well, and the value must leave 4096
	// bytes of room below MaxRecordSize. Default: 1048576 (1 MiB). Query
	// parameter: rsize.
	MaxReadSize int `url:"rsize"`

	// MaxRecordSize caps an RPC reply, in bytes, up to 4 GiB. Default:
	// 1 MiB plus 64 KiB. Query parameter: maxrecord.
	MaxRecordSize int `url:"maxrecord"`

	// MaxReadFile caps the bytes [FS.ReadFile] returns, in bytes. A file
	// that yields more fails with an error wrapping [io/fs.ErrInvalid]
	// instead of growing the buffer without limit; read such a file with
	// Open. ReadFile also stops 1 MiB past the size the server reported
	// for the file. Default: 268435456 (256 MiB), as for the other
	// protocols. Query parameter: maxreadfile.
	MaxReadFile int64 `url:"maxreadfile"`

	// ReadAhead is the number of MaxReadSize-sized chunks prefetched after
	// sequential reads of a file. Zero selects the default of 2; a
	// negative value disables read-ahead. At most 64. Query parameter:
	// readahead.
	ReadAhead int `url:"readahead"`

	// MountPort is the TCP port of the MOUNT service, which NFSv3 needs to
	// turn the export path into a file handle. Zero asks the portmapper on
	// port 111 of the server. NFSv4 ignores it. Valid values are 0 and
	// 1 to 65535. Default: 0. Query parameter: mountport.
	MountPort int `url:"mountport"`

	// PrivilegedPort makes the client connect from a source port below 1024,
	// trying 1023 down to 600. Linux knfsd exports with the default "secure"
	// option answer NFS4ERR_PERM to clients on other ports. The pseudo-root
	// is often exempt, so the server's root lists fine while an export
	// inside it fails. macOS and Windows let any user bind these ports;
	// Linux and the BSDs need root or CAP_NET_BIND_SERVICE. It cannot be
	// combined with Dialer. Default: false. Query parameter: privilegedport.
	PrivilegedPort bool `url:"privilegedport"`

	// Dialer connects to the server. Default: a [net.Dialer]. Not available
	// from a URL.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

	// log is built from the fs.WithLogger option; the nil Logger logs nothing.
	log logx.Logger

	// state reports connection state changes; nil without fs.WithStateFunc.
	state *statex.Reporter

	// dialBackend replaces the backend dialer in tests.
	dialBackend backendDialer

	// portmapAddr is the host:port of the portmapper that NFSv3 asks for the
	// MOUNT port. Empty means port 111 of the server. Tests set it, because
	// they cannot bind port 111.
	portmapAddr string
}

// backendDialer opens a backend for one protocol version.
type backendDialer func(ctx context.Context, cfg proto.Config, version string) (proto.Backend, error)

// resolved returns a copy of o with every default applied and every value
// checked. It is the only place where defaults are chosen.
func (o *Options) resolved() (Options, error) {
	var r Options
	if o != nil {
		r = *o
	}
	r.Versions = slices.Clone(r.Versions)
	r.GIDs = slices.Clone(r.GIDs)
	if len(r.Versions) == 0 {
		r.Versions = slices.Clone(defaultVersions)
	}
	if err := checkVersions(r.Versions); err != nil {
		return r, err
	}
	for _, d := range []struct {
		name string
		v    *time.Duration
		def  time.Duration
	}{
		{"DialTimeout", &r.DialTimeout, DefaultDialTimeout},
		{"CallTimeout", &r.CallTimeout, DefaultCallTimeout},
		{"RetryTimeout", &r.RetryTimeout, DefaultRetryTimeout},
	} {
		if *d.v < 0 {
			return r, fmt.Errorf("nfs: Options.%s is negative", d.name)
		}
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	for _, n := range []struct {
		name string
		v    *int
		def  int
	}{
		{"MaxOpenFiles", &r.MaxOpenFiles, DefaultMaxOpenFiles},
		{"MaxInFlight", &r.MaxInFlight, DefaultMaxInFlight},
		{"MaxReadSize", &r.MaxReadSize, DefaultMaxReadSize},
		{"MaxRecordSize", &r.MaxRecordSize, sunrpc.DefaultMaxRecordSize},
	} {
		if *n.v < 0 {
			return r, fmt.Errorf("nfs: Options.%s is negative", n.name)
		}
		if *n.v == 0 {
			*n.v = n.def
		}
	}
	switch {
	case r.MaxReadFile < 0:
		return r, errors.New("nfs: Options.MaxReadFile is negative")
	case r.MaxReadFile == 0:
		r.MaxReadFile = DefaultMaxReadFile
	}
	const maxUint32 = 1<<32 - 1
	if int64(r.MaxReadSize) > maxUint32 || int64(r.MaxRecordSize) > maxUint32 {
		return r, errors.New("nfs: Options.MaxReadSize or MaxRecordSize exceeds 4 GiB")
	}
	if r.MaxReadSize > r.MaxRecordSize-4096 {
		return r, fmt.Errorf("nfs: Options.MaxReadSize %d leaves no room in MaxRecordSize %d", r.MaxReadSize, r.MaxRecordSize)
	}
	if r.MountPort < 0 || r.MountPort > 65535 {
		return r, fmt.Errorf("nfs: Options.MountPort %d is outside 0 to 65535", r.MountPort)
	}
	if r.PrivilegedPort {
		if r.Dialer != nil {
			return r, errors.New("nfs: Options.PrivilegedPort and Options.Dialer cannot both be set")
		}
		r.Dialer = privilegedPortDialer{}.dial
	}
	if !r.Anonymous && r.UID == 0 && r.GID == 0 {
		r.UID, r.GID = processIDs()
	}
	switch {
	case r.ReadAhead == 0:
		r.ReadAhead = 2
	case r.ReadAhead < 0:
		r.ReadAhead = 0
	case r.ReadAhead > 64:
		return r, errors.New("nfs: Options.ReadAhead exceeds 64")
	}
	return r, nil
}

func checkVersions(vs []string) error {
	seen := map[string]bool{}
	for _, v := range vs {
		switch v {
		case "4.2", "4.1", "4.0", "3":
		default:
			return fmt.Errorf("nfs: unknown version %q (want 4.2, 4.1, 4.0 or 3)", v)
		}
		if seen[v] {
			return fmt.Errorf("nfs: version %q listed twice", v)
		}
		seen[v] = true
	}
	return nil
}

// processIDs returns the uid and gid of the current process, or the
// conventional "nobody" where the platform has none.
func processIDs() (uid, gid uint32) {
	const nobody = 65534
	uid, gid = nobody, nobody
	if u := os.Getuid(); u >= 0 {
		uid = uint32(u) //nolint:gosec // checked non-negative
	}
	if g := os.Getgid(); g >= 0 {
		gid = uint32(g) //nolint:gosec // checked non-negative
	}
	return uid, gid
}

// config builds the backend configuration for the server at addr.
func (o *Options) config(addr, export string) proto.Config {
	return proto.Config{
		Addr:          addr,
		Export:        export,
		UID:           o.UID,
		GID:           o.GID,
		GIDs:          o.GIDs,
		Anonymous:     o.Anonymous,
		DialTimeout:   o.DialTimeout,
		CallTimeout:   o.CallTimeout,
		RetryTimeout:  o.RetryTimeout,
		MaxOpenFiles:  o.MaxOpenFiles,
		MaxInFlight:   o.MaxInFlight,
		MaxReadSize:   uint32(o.MaxReadSize),   //nolint:gosec // range checked in resolved
		MaxRecordSize: uint32(o.MaxRecordSize), //nolint:gosec // range checked in resolved
		MountPort:     uint16(o.MountPort),     //nolint:gosec // range checked in resolved
		PortmapAddr:   o.portmapAddr,
		Dialer:        o.Dialer,
		Logger:        o.log,
		OnConn:        connHook(o.state),
	}
}

// Option sets one or more fields of [Options]. Pass options to [Dial] or,
// as [github.com/BeatGlow/fs.OpenOption] values, to
// [github.com/BeatGlow/fs.Open] together with an nfs:// URL. Precedence:
// defaults, then URL query parameters, then options in the order given.
type Option func(*Options)

// ApplyOpen implements [github.com/BeatGlow/fs.OpenOption]: it hands the option
// to the nfs opener. Open fails with [github.com/BeatGlow/fs.ErrOptionKind] for
// a URL of another kind.
func (o Option) ApplyOpen(c *fs.OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, "nfs")
}

var _ fs.OpenOption = Option(nil)

// WithVersions sets [Options.Versions], the protocol versions to try, most
// preferred first. URL parameter: vers.
func WithVersions(versions ...string) Option {
	return func(o *Options) { o.Versions = slices.Clone(versions) }
}

// WithIdentity sets [Options.UID], [Options.GID] and [Options.GIDs], the
// AUTH_SYS identity. URL parameters: uid, gid, gids.
func WithIdentity(uid, gid uint32, gids ...uint32) Option {
	return func(o *Options) {
		o.UID, o.GID, o.GIDs = uid, gid, slices.Clone(gids)
	}
}

// WithAnonymous sets [Options.Anonymous]: AUTH_NONE instead of AUTH_SYS.
// URL parameter: anonymous.
func WithAnonymous() Option { return func(o *Options) { o.Anonymous = true } }

// WithTimeouts sets [Options.DialTimeout], [Options.CallTimeout] and
// [Options.RetryTimeout]. A zero argument leaves that field as it was (the
// URL's value, an earlier option's, or else the default). URL parameters:
// dialtimeout, timeout, retrytimeout.
func WithTimeouts(dial, call, retry time.Duration) Option {
	return func(o *Options) {
		setIfNonZero(&o.DialTimeout, dial)
		setIfNonZero(&o.CallTimeout, call)
		setIfNonZero(&o.RetryTimeout, retry)
	}
}

// WithLimits sets [Options.MaxOpenFiles] and [Options.MaxInFlight]. A zero
// argument leaves that field as it was. URL parameters: maxopen,
// maxinflight.
func WithLimits(maxOpenFiles, maxInFlight int) Option {
	return func(o *Options) {
		setIfNonZero(&o.MaxOpenFiles, maxOpenFiles)
		setIfNonZero(&o.MaxInFlight, maxInFlight)
	}
}

// WithSizes sets [Options.MaxReadSize] and [Options.MaxRecordSize], in
// bytes. A zero argument leaves that field as it was. URL parameters: rsize,
// maxrecord.
func WithSizes(maxRead, maxRecord int) Option {
	return func(o *Options) {
		setIfNonZero(&o.MaxReadSize, maxRead)
		setIfNonZero(&o.MaxRecordSize, maxRecord)
	}
}

// setIfNonZero stores v in *p unless v is the zero value.
func setIfNonZero[T comparable](p *T, v T) {
	var zero T
	if v != zero {
		*p = v
	}
}

// WithMaxReadFile sets [Options.MaxReadFile], the most bytes [FS.ReadFile]
// returns. Zero selects the default. URL parameter: maxreadfile.
func WithMaxReadFile(n int64) Option { return func(o *Options) { o.MaxReadFile = n } }

// WithReadAhead sets [Options.ReadAhead], the chunks prefetched after
// sequential reads: zero selects the default, a negative value disables
// read-ahead. URL parameter: readahead.
func WithReadAhead(n int) Option { return func(o *Options) { o.ReadAhead = n } }

// WithPrivilegedPort sets [Options.PrivilegedPort]: connect from a source port
// below 1024. URL parameter: privilegedport.
func WithPrivilegedPort() Option { return func(o *Options) { o.PrivilegedPort = true } }

// WithMountPort sets [Options.MountPort], the TCP port of the MOUNT service
// that NFSv3 uses. Zero asks the portmapper. URL parameter: mountport.
func WithMountPort(port int) Option { return func(o *Options) { o.MountPort = port } }

// WithDialer sets [Options.Dialer], the function that connects to the
// server. It has no URL parameter.
func WithDialer(d func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *Options) { o.Dialer = d }
}

// withBackend replaces the backend dialer in tests.
func withBackend(d backendDialer) Option { return func(o *Options) { o.dialBackend = d } }

// apply sets o from opts in order. Nil options are skipped.
func (o *Options) apply(opts []Option) {
	for _, f := range opts {
		if f != nil {
			f(o)
		}
	}
}
