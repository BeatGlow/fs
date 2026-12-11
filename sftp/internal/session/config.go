package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/sftp/internal/client"
)

// DefaultDialTimeout bounds one connection attempt when [Config.DialTimeout]
// is zero. It is longer than defaults.DialTimeout because it also covers the SSH
// handshake, authentication and the SFTP version exchange.
const DefaultDialTimeout = 15 * time.Second

// HostKeyPolicy says how the server's host key is checked.
type HostKeyPolicy int

// Host key policies. The zero value is [HostKeyDefault].
const (
	// HostKeyDefault is known_hosts with the application's trust provider
	// for unknown and changed keys, or trust on first use without one.
	HostKeyDefault HostKeyPolicy = iota

	// HostKeyStrict accepts only keys listed in known_hosts.
	HostKeyStrict

	// HostKeyAcceptNew records the key of an unknown host in the first
	// known_hosts file and rejects a changed key.
	HostKeyAcceptNew

	// HostKeyInsecure accepts any key. Code only: it cannot be read from
	// text.
	HostKeyInsecure
)

// String returns the policy name used in URLs.
func (p HostKeyPolicy) String() string {
	switch p {
	case HostKeyDefault:
		return "default"
	case HostKeyStrict:
		return "strict"
	case HostKeyAcceptNew:
		return "accept-new"
	case HostKeyInsecure:
		return "insecure"
	}
	return fmt.Sprintf("HostKeyPolicy(%d)", int(p))
}

// MarshalText implements encoding.TextMarshaler.
func (p HostKeyPolicy) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler. It accepts "strict"
// and "accept-new". It rejects "insecure" on purpose, so a URL cannot turn
// host key checking off.
func (p *HostKeyPolicy) UnmarshalText(b []byte) error {
	switch string(b) {
	case "default":
		*p = HostKeyDefault
	case "strict":
		*p = HostKeyStrict
	case "accept-new":
		*p = HostKeyAcceptNew
	case "insecure":
		return errors.New(`host key policy "insecure" cannot be set from text; use the Go option`)
	default:
		return fmt.Errorf("unknown host key policy %q (want default, strict or accept-new)", b)
	}
	return nil
}

// AgentMode says whether to use the ssh-agent.
type AgentMode int

// Agent modes. The zero value is [AgentAuto].
const (
	AgentAuto AgentMode = iota // uses the agent when SSH_AUTH_SOCK names a reachable one.
	AgentOn                    // requires the agent: an unreachable agent fails the dial.
	AgentOff                   // never contacts the agent.
)

// String returns the mode name used in URLs.
func (m AgentMode) String() string {
	switch m {
	case AgentAuto:
		return "auto"
	case AgentOn:
		return "on"
	case AgentOff:
		return "off"
	}
	return fmt.Sprintf("AgentMode(%d)", int(m))
}

// MarshalText implements encoding.TextMarshaler.
func (m AgentMode) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (m *AgentMode) UnmarshalText(b []byte) error {
	switch string(b) {
	case "auto":
		*m = AgentAuto
	case "on":
		*m = AgentOn
	case "off":
		*m = AgentOff
	default:
		return fmt.Errorf("unknown agent mode %q (want auto, on or off)", b)
	}
	return nil
}

// Config describes how to reach and log in to one server.
type Config struct {
	// Addr is the server address, host:port. It is the server's identity:
	// host key lookups and trust requests use it.
	Addr string

	// DialAddr, when not empty, is the host:port to connect to instead of
	// Addr. Addr stays the identity.
	DialAddr string

	// User is the login name. Required.
	User string

	// Kind and Host label requests to Creds. Host defaults to Addr.
	Kind string
	Host string

	// Dialer connects the TCP socket. Default: a [net.Dialer].
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

	// DialTimeout bounds TCP connect, handshake, authentication and the
	// SFTP version exchange. Default [DefaultDialTimeout].
	DialTimeout time.Duration

	// RetryTimeout bounds the redials after a connection dies. Zero or
	// negative means a dead connection is not redialed.
	RetryTimeout time.Duration

	// KeepAlive is the interval between keepalive@openssh.com requests.
	// Zero or negative disables them.
	KeepAlive time.Duration

	// HostKeyCallback replaces all host key checking. Policy
	// [HostKeyInsecure] skips it. Otherwise Pins (fingerprints accepted
	// outright) and Trust (which decides about every other key) apply.
	Policy          HostKeyPolicy
	HostKeyCallback ssh.HostKeyCallback
	Pins            []string
	Trust           fs.TrustProvider

	// Creds supplies the password and key passphrases lazily. Keys supplies
	// private keys to offer.
	Creds fs.CredentialsProvider
	Keys  fs.KeyProvider

	// Password is used when Creds is nil, once.
	Password string

	// KeyFiles lists private key files to offer.
	KeyFiles []string

	// Agent and AgentSock choose the ssh-agent. AgentSock is the path of
	// its unix socket; empty means there is no agent.
	Agent     AgentMode
	AgentSock string

	// Client configures the SFTP client on each connection. Its Logger is
	// overwritten with Logger.
	Client client.Config

	// Logger receives Debug and Warn records.
	Logger logx.Logger
}

func (c *Config) dialTimeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return DefaultDialTimeout
}

func (c *Config) host() string {
	if c.Host != "" {
		return c.Host
	}
	return c.Addr
}
