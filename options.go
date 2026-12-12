package fs

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/adrg/xdg"
)

// ConfigDir is the directory below which file systems keep files for the
// user by default, such as the SFTP client's ssh_known_hosts. It is
// "beatglow-fs" below the user's XDG config directory: $XDG_CONFIG_HOME when
// that is set, otherwise the platform default (~/.config on Linux and the
// BSDs, ~/Library/Application Support on macOS, %LOCALAPPDATA% on Windows).
// It is "" when no config directory can be found, and nothing creates it
// until a file is written there.
//
// An application may set it once at startup, before opening any file
// system; [WithConfigDir] overrides it for one Open without changing it.
var ConfigDir = defaultConfigDir()

func defaultConfigDir() string {
	if xdg.ConfigHome == "" {
		return ""
	}
	return filepath.Join(xdg.ConfigHome, "beatglow-fs")
}

// OpenConfig holds the options passed to Open. Openers read it; callers
// set it through [OpenOption] values.
type OpenConfig struct {
	// Credentials supplies user names and secrets when the server asks
	// for them. Nil means only credentials in the URL, if any, are used.
	Credentials CredentialsProvider

	// Logger receives log records from the file system. It is nil when no
	// WithLogger option was given, which means nothing is logged; Open sets
	// it to [slog.Default]() for [WithLogger](nil). Protocol packages wrap it
	// with internal/logx.
	Logger *slog.Logger

	// StateFunc is called when the state of the file system's connection
	// changes. It is nil when no [WithStateFunc] option was given. Protocol
	// packages call it through internal/statex, never directly.
	StateFunc func(State, error)

	protocol []protocolOption

	roots     *x509.CertPool
	pins      []string
	addr      netip.Addr
	configDir string
	configErr error
}

type protocolOption struct {
	kinds []string
	value any
}

// AddProtocolOption records v as an option for the file system kinds listed.
// Protocol packages call it from the ApplyOpen method of their option type;
// their opener reads the values back with [OpenConfig.ProtocolOptions]. Open
// fails if an option does not list the kind being opened.
func (c *OpenConfig) AddProtocolOption(v any, kinds ...string) {
	lower := make([]string, len(kinds))
	for i, k := range kinds {
		lower[i] = strings.ToLower(k)
	}
	c.protocol = append(c.protocol, protocolOption{kinds: lower, value: v})
}

// ProtocolOptions returns, in the order given to Open, the values added
// for kind with [OpenConfig.AddProtocolOption].
func (c *OpenConfig) ProtocolOptions(kind string) []any {
	kind = strings.ToLower(kind)
	var out []any
	for _, o := range c.protocol {
		if slices.Contains(o.kinds, kind) {
			out = append(out, o.value)
		}
	}
	return out
}

// OpenOption configures Open. The fs package provides [WithCredentials] and
// WithLogger; protocol packages provide options of their own (for example
// http.WithStatMissing) whose ApplyOpen calls AddProtocolOption.
type OpenOption interface {
	ApplyOpen(c *OpenConfig)
}

type openOptionFunc func(*OpenConfig)

func (f openOptionFunc) ApplyOpen(c *OpenConfig) { f(c) }

// WithCredentials makes Open pass p to the file system, which calls it
// when the server requires a login.
func WithCredentials(p CredentialsProvider) OpenOption {
	return openOptionFunc(func(c *OpenConfig) { c.Credentials = p })
}

// WithLogger makes the file system log through l. Without WithLogger
// nothing is logged, not even warnings. WithLogger(nil) logs through
// [slog.Default](), so the application's [slog.SetDefault] controls output.
// Other logging libraries plug in through a [slog.Handler].
func WithLogger(l *slog.Logger) OpenOption {
	return openOptionFunc(func(c *OpenConfig) {
		if l == nil {
			l = slog.Default()
		}
		c.Logger = l
	})
}

// WithStateFunc makes the file system call f each time the state of its
// connection changes: [StateConnecting] and then [StateConnected] at open,
// [StateReconnecting] while it redials, [StateAuthRequired],
// [StateTrustRequired] or [StateUnreachable] when it fails, and
// [StateClosed] after Close. err is the error behind the change, or nil. When
// Open fails, f hears the state the error implies and then StateClosed, before
// Open returns, so every sequence ends with StateClosed. A failure that maps
// to no state is reported as [StateUnreachable].
// HTTP, WebDAV and UPnP keep no connection, so their state follows the last
// request or [Ping].
//
// The calls follow these rules:
//   - A change to the state already reported is dropped, even with another
//     error.
//   - Calls are made one at a time, in order, on a goroutine of their own
//     and never with a lock held, so f may call back into the file system.
//     A slow f does not slow the file system.
//   - If f falls behind, the oldest changes not yet delivered are dropped,
//     so the latest state always arrives.
//   - [StateClosed] is the last call, made exactly once. Close on the file
//     system returns only after it, and every change queued before it, has
//     been delivered, so f has seen the whole sequence when Close returns.
//   - f must not call Close on the file system it watches: Close waits for
//     the delivery that f is in the middle of, so the call would never
//     return. Close it from another goroutine instead.
//   - Without WithStateFunc, or with a nil f, nothing is tracked and the
//     file system does no extra work.
func WithStateFunc(f func(State, error)) OpenOption {
	return openOptionFunc(func(c *OpenConfig) { c.StateFunc = f })
}

// ErrOptionKind is returned by Open when a protocol option is given for a
// different kind of file system than the URI names, for example an http
// option with an nfs:// URI.
var ErrOptionKind = errors.New("fs: option does not apply to this file system kind")

// NewOpenConfig applies opts, in order, to a new [OpenConfig] for the file
// system kind and checks that every protocol option lists kind; otherwise it
// returns an error wrapping [ErrOptionKind]. Nil options are skipped. Open uses
// it, and protocol packages call it from their Dial functions so that Dial and
// Open take the same path: the caller then reads cfg.Credentials, cfg.Logger
// and cfg.ProtocolOptions(kind).
func NewOpenConfig(kind string, opts ...OpenOption) (*OpenConfig, error) {
	kind = strings.ToLower(kind)
	cfg := &OpenConfig{}
	for _, o := range opts {
		if o != nil {
			o.ApplyOpen(cfg)
		}
	}
	if cfg.configErr != nil {
		return nil, cfg.configErr
	}
	for _, po := range cfg.protocol {
		if !slices.Contains(po.kinds, kind) {
			return nil, fmt.Errorf("fs: %T for %v used with %q: %w", po.value, po.kinds, kind, ErrOptionKind)
		}
	}
	return cfg, nil
}

// WithRootCAs makes TLS-using file systems verify servers against pool
// instead of the system roots, for example to trust an internal CA. It
// replaces the system roots (add them with [x509.SystemCertPool] and
// CertPool.AppendCertsFromPEM if both are wanted). A protocol's own
// WithTLSConfig takes precedence. A nil pool restores the system roots.
func WithRootCAs(pool *x509.CertPool) OpenOption {
	return openOptionFunc(func(c *OpenConfig) { c.roots = pool })
}

// WithRootCAFiles is like [WithRootCAs] for the certificates in the PEM files
// at paths. Certificates from a [WithRootCAs] option given earlier are kept.
// A file that can't be read, or that holds no certificate, makes Open fail.
func WithRootCAFiles(paths ...string) OpenOption {
	return openOptionFunc(func(c *OpenConfig) {
		if c.configErr != nil {
			return
		}
		pool := x509.NewCertPool()
		if c.roots != nil {
			pool = c.roots.Clone()
		}
		for _, p := range paths {
			b, err := os.ReadFile(p) //nolint:gosec // the caller names the CA files
			if err != nil {
				c.configErr = fmt.Errorf("fs: root CA file: %w", err)
				return
			}
			if !pool.AppendCertsFromPEM(b) {
				c.configErr = fmt.Errorf("fs: root CA file %q: no certificates: %w", p, ErrInvalid)
				return
			}
		}
		c.roots = pool
	})
}

// RootCAs returns the pool set with [WithRootCAs] or [WithRootCAFiles], or nil
// for the system roots. Protocols with TLS use it unless the caller gave a
// TLS configuration of their own.
func (c *OpenConfig) RootCAs() *x509.CertPool { return c.roots }

// WithAddress makes network file systems connect to addr instead of
// resolving the URL's host. The URL's host stays the server's identity: it
// is the name TLS certificates are checked against and sent as SNI, the
// known_hosts entry for SSH host keys, and the SMB/NTLM target name. The
// port still comes from the URL or the protocol's default. Package
// discover uses it to open a server by the address that answered while
// trust stays bound to the announced name, so a spoofed DNS answer cannot
// redirect the connection and an impostor at another address still meets
// a changed-key or name-mismatch check. An invalid addr clears the option.
func WithAddress(addr netip.Addr) OpenOption {
	return openOptionFunc(func(c *OpenConfig) { c.addr = addr })
}

// Address returns the address set with [WithAddress], or the zero (invalid)
// [netip.Addr] when the URL's host is to be resolved as usual. A zone, as in
// fe80::1%en0, is kept.
func (c *OpenConfig) Address() netip.Addr { return c.addr }

// WithConfigDir makes the file system keep its files for the user below dir
// instead of [ConfigDir], for this Open only. The SFTP client records host
// keys in dir/ssh_known_hosts, for example. WithConfigDir("") restores
// ConfigDir.
func WithConfigDir(dir string) OpenOption {
	return openOptionFunc(func(c *OpenConfig) { c.configDir = dir })
}

// ConfigDir returns the directory set with [WithConfigDir], or the package
// variable [ConfigDir] when none was given. It is "" when neither names a
// directory.
func (c *OpenConfig) ConfigDir() string {
	if c.configDir != "" {
		return c.configDir
	}
	return ConfigDir
}
