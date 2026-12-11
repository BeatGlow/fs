package session

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
)

// requestURL is the URL that trust and credential requests carry: the
// server address and the user, never a password.
func (c *Config) requestURL() *url.URL {
	kind := c.Kind
	if kind == "" {
		kind = "sftp"
	}
	u := &url.URL{Scheme: kind, Host: c.host()}
	if c.User != "" {
		u.User = url.User(c.User)
	}
	return fs.RequestURL(u)
}

// revoked reports whether the trust provider knows key as revoked for this
// server. It is false when the host key policy does not use a provider or
// the provider cannot tell.
func (c *Config) revoked(key ssh.PublicKey) bool {
	if c.HostKeyCallback != nil || c.Policy == HostKeyInsecure {
		return false
	}
	r, ok := c.Trust.(interface {
		Revoked(addr string, key ssh.PublicKey) bool
	})
	if !ok {
		return false
	}
	addr, err := hostAddr(c.requestURL())
	return err == nil && r.Revoked(addr, key)
}

// hostKey returns the callback to check host keys with and the host key
// algorithms to offer (nil for the library's default).
//
// The order is: [Config.HostKeyCallback] replaces everything; the insecure
// policy checks nothing; otherwise a key marked revoked is refused, a key
// whose fingerprint is in [Config.Pins] is accepted, and any other key goes to
// [Config.Trust]. The revoked check needs a trust provider that can answer
// it, such as [KnownHosts]; a provider that cannot is asked only about keys
// that are not pinned.
func (c *Config) hostKey(ctx context.Context) (ssh.HostKeyCallback, []string, error) {
	if c.HostKeyCallback != nil {
		return c.HostKeyCallback, nil, nil
	}
	if c.Policy == HostKeyInsecure {
		c.Logger.Warn(ctx, "sftp host key verification is disabled", slog.String(logx.KeyHost, c.host()))
		return ssh.InsecureIgnoreHostKey(), nil, nil //nolint:gosec // opt-in through the Go option, warned about above
	}
	if c.Trust == nil {
		return nil, nil, errors.New("sftp: no host key trust provider")
	}
	var algs []string
	if ap, ok := c.Trust.(interface{ HostKeyAlgorithms(addr string) []string }); ok {
		algs = ap.HostKeyAlgorithms(c.Addr)
	}
	u := c.requestURL()
	pins := c.Pins
	cb := func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		if slices.Contains(pins, fp) {
			if c.revoked(key) {
				return &HostKeyError{Host: hostname, KeyType: key.Type(), Fingerprint: fp, Revoked: true}
			}
			return nil
		}
		ok, err := c.Trust.Trust(ctx, fs.TrustRequest{URL: u, Type: key.Type(), Raw: key.Marshal(), Fingerprint: fp, Reason: "unknown host key"})
		if err != nil {
			return err
		}
		if !ok {
			return &HostKeyError{Host: hostname, KeyType: key.Type(), Fingerprint: fp}
		}
		return nil
	}
	return cb, algs, nil
}
