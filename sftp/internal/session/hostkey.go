package session

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"personal/fs/internal/logx"
)

// appendMu serializes appends to known_hosts files within this process.
var appendMu sync.Mutex

// hostKey returns the callback to check host keys with and the host key
// algorithms to offer (nil for the library's default). It reads the
// known_hosts files, so each connection sees changes made since the last.
func (c *Config) hostKey(ctx context.Context, addr string) (ssh.HostKeyCallback, []string, error) {
	if c.HostKeyCallback != nil {
		return c.HostKeyCallback, nil, nil
	}
	if c.Policy == HostKeyInsecure {
		c.Logger.Warn(ctx, "sftp host key verification is disabled", slog.String(logx.KeyHost, c.host()))
		return ssh.InsecureIgnoreHostKey(), nil, nil //nolint:gosec // opt-in through the Go option, warned about above
	}
	files := c.KnownHosts
	if len(files) == 0 {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil, fmt.Errorf("sftp: no known_hosts file given and no home directory: %w", err)
		}
		files = []string{filepath.Join(home, ".ssh", "known_hosts")}
	}
	if c.Policy == HostKeyAcceptNew {
		if err := ensureFile(files[0]); err != nil {
			return nil, nil, fmt.Errorf("sftp: known_hosts: %w", err)
		}
	}
	inner, err := knownhosts.New(files...)
	if err != nil {
		return nil, nil, fmt.Errorf("sftp: known_hosts: %w", err)
	}
	algs := knownAlgorithms(inner, addr)

	acceptNew := c.Policy == HostKeyAcceptNew
	log := c.Logger
	cb := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := inner(hostname, remote, key)
		if err == nil {
			return nil
		}
		he := &HostKeyError{Host: hostname, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}
		var ke *knownhosts.KeyError
		var re *knownhosts.RevokedError
		switch {
		case errors.As(err, &re):
			he.Revoked = true
		case errors.As(err, &ke):
			he.Changed = len(ke.Want) > 0
			for _, w := range ke.Want {
				he.Known = append(he.Known, ssh.FingerprintSHA256(w.Key))
			}
		default:
			return err
		}
		if acceptNew && !he.Changed && !he.Revoked {
			if err := appendKey(files[0], hostname, key); err != nil {
				return fmt.Errorf("sftp: recording host key: %w", err)
			}
			log.Debug(context.Background(), "sftp host key recorded",
				slog.String(logx.KeyHost, hostname), slog.String("fingerprint", he.Fingerprint))
			return nil
		}
		return he
	}
	return cb, algs, nil
}

// knownAlgorithms asks the checker which keys it lists for addr and returns
// the signature algorithms that fit them, or nil when there are none. The
// probe is a key that no file lists, so the checker answers with a
// [*knownhosts.KeyError] that carries the listed keys.
func knownAlgorithms(check ssh.HostKeyCallback, addr string) []string {
	probe, err := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		return nil
	}
	err = check(addr, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}, probe)
	var ke *knownhosts.KeyError
	if !errors.As(err, &ke) {
		return nil
	}
	var algs []string
	add := func(a ...string) {
		for _, x := range a {
			if !slices.Contains(algs, x) {
				algs = append(algs, x)
			}
		}
	}
	for _, w := range ke.Want {
		switch t := w.Key.Type(); t {
		case ssh.KeyAlgoRSA:
			add(ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
			add(t)
		}
	}
	return algs
}

// ensureFile creates name, and its directory, if they do not exist.
func ensureFile(name string) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // the path is the caller's configuration
	if err != nil {
		return err
	}
	return f.Close()
}

// appendKey adds a line for hostname and key to the file.
func appendKey(name, hostname string, key ssh.PublicKey) error {
	appendMu.Lock()
	defer appendMu.Unlock()
	f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // the path is the caller's configuration
	if err != nil {
		return err
	}
	_, err = f.WriteString(knownhosts.Line([]string{hostname}, key) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
