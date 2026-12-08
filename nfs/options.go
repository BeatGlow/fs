package nfs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"time"

	"personal/fs/internal/sunrpc"
	"personal/fs/nfs/internal/proto"
)

// Defaults applied by [Dial] to zero [Options] fields.
const (
	DefaultPort         = "2049"
	DefaultDialTimeout  = 10 * time.Second
	DefaultCallTimeout  = 30 * time.Second
	DefaultRetryTimeout = 90 * time.Second
	DefaultMaxOpenFiles = 64
	DefaultMaxInFlight  = 16
	DefaultMaxReadSize  = 1 << 20
)

// defaultVersions is the order in which [Dial] tries protocol versions.
var defaultVersions = []string{"4.2", "4.1", "4.0"}

// Options configures [Dial]. A nil *Options and the zero value both select
// the defaults.
type Options struct {
	// Versions lists the protocol versions to try, most preferred first.
	// Valid entries are "4.2", "4.1" and "4.0". Dial uses the first one the
	// server supports. The default is {"4.2", "4.1", "4.0"}.
	Versions []string

	// UID, GID and GIDs are the identity sent in AUTH_SYS credentials. If
	// both UID and GID are zero, the IDs of the current process are used
	// (or 65534 where the platform has none); to act as root, run as root.
	UID, GID uint32
	GIDs     []uint32
	// Anonymous sends AUTH_NONE instead of AUTH_SYS and ignores UID, GID
	// and GIDs.
	Anonymous bool

	// DialTimeout bounds connecting. Default 10s.
	DialTimeout time.Duration
	// CallTimeout bounds each protocol call. Default 30s.
	CallTimeout time.Duration
	// RetryTimeout bounds how long a call is retried while the server
	// answers that it is busy or in its grace period. Default 90s.
	RetryTimeout time.Duration

	// MaxOpenFiles bounds regular files open at once. Default 64.
	MaxOpenFiles int
	// MaxInFlight bounds concurrent RPC calls on the connection. Default 16.
	MaxInFlight int
	// MaxReadSize caps the bytes requested per READ. Default 1 MiB; the
	// server's own limit applies as well.
	MaxReadSize int
	// MaxRecordSize caps an RPC reply. Default 1 MiB plus 64 KiB. It must
	// leave room for MaxReadSize.
	MaxRecordSize int

	// ReadAhead is the number of MaxReadSize-sized chunks prefetched after
	// sequential reads of a file. Zero means 2; a negative value disables
	// read-ahead. At most 64.
	ReadAhead int

	// Dialer connects to the server. The default is a [net.Dialer].
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
	// Logger receives debug messages. Nil discards them.
	Logger *slog.Logger

	// dialBackend replaces the backend dialer in tests.
	dialBackend backendDialer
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
	const maxUint32 = 1<<32 - 1
	if r.MaxReadSize > maxUint32 || r.MaxRecordSize > maxUint32 {
		return r, errors.New("nfs: Options.MaxReadSize or MaxRecordSize exceeds 4 GiB")
	}
	if r.MaxReadSize > r.MaxRecordSize-4096 {
		return r, fmt.Errorf("nfs: Options.MaxReadSize %d leaves no room in MaxRecordSize %d", r.MaxReadSize, r.MaxRecordSize)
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
	if r.Logger == nil {
		r.Logger = slog.New(slog.DiscardHandler)
	}
	return r, nil
}

func checkVersions(vs []string) error {
	seen := map[string]bool{}
	for _, v := range vs {
		switch v {
		case "4.2", "4.1", "4.0":
		case "3":
			return errors.New(`nfs: version "3" is not supported yet`)
		default:
			return fmt.Errorf("nfs: unknown version %q (want 4.2, 4.1 or 4.0)", v)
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
		Dialer:        o.Dialer,
		Logger:        o.Logger,
	}
}
