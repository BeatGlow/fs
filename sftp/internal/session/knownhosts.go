package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // the known_hosts hash format is HMAC-SHA1
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	pfs "github.com/BeatGlow/fs"
)

// DefaultKnownHosts is the known_hosts file used when none is given.
const DefaultKnownHosts = "~/.ssh/known_hosts"

// khMu serializes every known_hosts file operation in the process, so two
// connections to one unknown host cannot both ask and both append.
var khMu sync.Mutex

// KnownHosts is a [pfs.ManagedTrustProvider] over OpenSSH known_hosts files.
// See sftp.KnownHosts for the documented behavior.
type KnownHosts struct {
	files []string
	ask   pfs.TrustProvider
}

var _ pfs.ManagedTrustProvider = (*KnownHosts)(nil)

// NewKnownHosts returns a KnownHosts over files. The first file is the one
// that is created, appended to and rewritten; the others are only read. An
// empty list means [DefaultKnownHosts]. A nil ask declines every key that
// the files do not list.
func NewKnownHosts(files []string, ask pfs.TrustProvider) *KnownHosts {
	if len(files) == 0 {
		files = []string{DefaultKnownHosts}
	}
	return &KnownHosts{files: slices.Clone(files), ask: ask}
}

func expandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("sftp: known_hosts %q: no home directory: %w", p, err)
	}
	return filepath.Join(home, p[1:]), nil
}

func (k *KnownHosts) paths() ([]string, error) {
	out := make([]string, len(k.files))
	for i, f := range k.files {
		p, err := expandHome(f)
		if err != nil {
			return nil, err
		}
		out[i] = p
	}
	return out, nil
}

// hostAddr returns the host:port the host key belongs to.
func hostAddr(u *url.URL) (string, error) {
	if u == nil || u.Hostname() == "" {
		return "", errors.New("sftp: trust request has no host")
	}
	port := u.Port()
	if port == "" {
		port = "22"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

var probeRemote = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}

// Trust implements [pfs.TrustProvider]. A key that a file lists for the host
// is accepted without asking. Otherwise Trust asks, and on acceptance
// records the key: an unknown host gets a new hashed line, a changed key
// replaces the lines of that host. A decline is a [*HostKeyError].
func (k *KnownHosts) Trust(ctx context.Context, req pfs.TrustRequest) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key, err := ssh.ParsePublicKey(req.Raw)
	if err != nil {
		return false, fmt.Errorf("sftp: host key: %w", err)
	}
	addr, err := hostAddr(req.URL)
	if err != nil {
		return false, err
	}
	files, err := k.paths()
	if err != nil {
		return false, err
	}
	khMu.Lock()
	defer khMu.Unlock()
	if err := ensureFile(files[0]); err != nil {
		return false, fmt.Errorf("sftp: known_hosts: %w", err)
	}
	check, err := knownhosts.New(files...)
	if err != nil {
		return false, fmt.Errorf("sftp: known_hosts: %w", err)
	}
	err = check(addr, probeRemote, key)
	if err == nil {
		return true, nil
	}
	he := &HostKeyError{Host: addr, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}
	var ke *knownhosts.KeyError
	var re *knownhosts.RevokedError
	switch {
	case errors.As(err, &re):
		he.Revoked = true
		return false, he
	case errors.As(err, &ke):
		he.Changed = len(ke.Want) > 0
		for _, w := range ke.Want {
			he.Known = append(he.Known, ssh.FingerprintSHA256(w.Key))
			he.Lines = append(he.Lines, fmt.Sprintf("%s:%d", w.Filename, w.Line))
		}
	default:
		return false, fmt.Errorf("sftp: known_hosts: %w", err)
	}
	if k.ask == nil {
		return false, he
	}
	req.Type, req.Fingerprint, req.Changed = key.Type(), he.Fingerprint, he.Changed
	req.Reason = "unknown host key"
	if he.Changed {
		req.Reason = "host key changed"
	}
	ok, err := k.ask.Trust(ctx, req)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, he
	}
	if he.Changed {
		err = replaceHost(files[0], addr, key)
	} else {
		err = appendKey(files[0], addr, key)
	}
	if err != nil {
		return false, fmt.Errorf("sftp: recording host key: %w", err)
	}
	return true, nil
}

// HostKeyAlgorithms returns the signature algorithms that fit the keys the
// files list for addr, or nil when they list none. The caller offers them
// so that a host with an RSA entry is not shown an ed25519 key first.
func (k *KnownHosts) HostKeyAlgorithms(addr string) []string {
	files, err := k.paths()
	if err != nil {
		return nil
	}
	khMu.Lock()
	defer khMu.Unlock()
	check, err := knownhosts.New(files...)
	if err != nil {
		return nil
	}
	return knownAlgorithms(check, addr)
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
	err = check(addr, probeRemote, probe)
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

// line is one line of a known_hosts file.
type line struct {
	text   string
	no     int // 1-based
	marker string
	hosts  []string
	key    ssh.PublicKey // nil for comments, blanks and lines that do not parse
}

func parseLines(data []byte) []line {
	var out []line
	for i, text := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if i == 0 && len(data) == 0 {
			break
		}
		l := line{text: text, no: i + 1}
		if t := strings.TrimSpace(text); t != "" && !strings.HasPrefix(t, "#") {
			if marker, hosts, key, _, _, err := ssh.ParseKnownHosts([]byte(text)); err == nil {
				l.marker, l.hosts, l.key = marker, hosts, key
			}
		}
		out = append(out, l)
	}
	return out
}

func readLines(path string) ([]line, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path is the caller's configuration
	if err != nil {
		return nil, err
	}
	return parseLines(data), nil
}

func render(lines []line) []byte {
	var b bytes.Buffer
	for _, l := range lines {
		b.WriteString(l.text)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// matchHost reports whether a host pattern of a known_hosts line names addr
// exactly. Wildcard and negated patterns never match, so rewriting a file
// leaves them alone.
func matchHost(pattern, addr string) bool {
	norm := knownhosts.Normalize(addr)
	if strings.HasPrefix(pattern, "|1|") {
		parts := strings.Split(pattern, "|")
		if len(parts) != 4 {
			return false
		}
		salt, err1 := base64.StdEncoding.DecodeString(parts[2])
		want, err2 := base64.StdEncoding.DecodeString(parts[3])
		if err1 != nil || err2 != nil {
			return false
		}
		m := hmac.New(sha1.New, salt) //nolint:gosec // the known_hosts hash format
		m.Write([]byte(norm))
		return hmac.Equal(m.Sum(nil), want)
	}
	return strings.EqualFold(pattern, norm)
}

func keyLine(addr string, key ssh.PublicKey) string {
	h := knownhosts.HashHostname(knownhosts.Normalize(addr))
	return h + " " + strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
}

func ensureFile(name string) error {
	if _, err := os.Stat(name); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // the path is the caller's configuration
	if err != nil {
		return err
	}
	return f.Close()
}

func appendKey(name, addr string, key ssh.PublicKey) error {
	lines, err := readLines(name)
	if err != nil {
		return err
	}
	lines = append(lines, line{text: keyLine(addr, key)})
	return writeAtomic(name, render(lines))
}

// replaceHost drops every key line of addr and adds one for key.
func replaceHost(name, addr string, key ssh.PublicKey) error {
	lines, err := readLines(name)
	if err != nil {
		return err
	}
	lines = slices.DeleteFunc(lines, func(l line) bool {
		return l.key != nil && l.marker == "" && slices.ContainsFunc(l.hosts, func(h string) bool { return matchHost(h, addr) })
	})
	lines = append(lines, line{text: keyLine(addr, key)})
	return writeAtomic(name, render(lines))
}

// writeAtomic replaces name with data through a temporary file and a rename.
// A symbolic link is followed, so a dotfile manager's link stays a link.
func writeAtomic(name string, data []byte) error {
	if target, err := filepath.EvalSymlinks(name); err == nil {
		name = target
	}
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(name); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(name), filepath.Base(name)+".tmp*")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), name); err != nil {
		return err
	}
	ok = true
	return nil
}

// Entry IDs are "L<line>:<fingerprint>", or "R<line>:<fingerprint>" for a
// read-only @revoked or @cert-authority line.
func entryID(l line) string {
	p := "L"
	if l.marker != "" {
		p = "R"
	}
	return p + strconv.Itoa(l.no) + ":" + ssh.FingerprintSHA256(l.key)
}

// TrustEntries implements [pfs.ManagedTrustProvider]: one entry per key line
// of the first file. Host is the line's first host pattern, or "" when the
// line is hashed. Lines with @revoked or @cert-authority are listed with an
// ID that starts with "R" and cannot be removed.
func (k *KnownHosts) TrustEntries(ctx context.Context) ([]pfs.TrustEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	files, err := k.paths()
	if err != nil {
		return nil, err
	}
	khMu.Lock()
	defer khMu.Unlock()
	if err := ensureFile(files[0]); err != nil {
		return nil, fmt.Errorf("sftp: known_hosts: %w", err)
	}
	lines, err := readLines(files[0])
	if err != nil {
		return nil, err
	}
	var out []pfs.TrustEntry
	for _, l := range lines {
		if l.key == nil {
			continue
		}
		e := pfs.TrustEntry{ID: entryID(l), Type: l.key.Type(), Fingerprint: ssh.FingerprintSHA256(l.key)}
		if len(l.hosts) > 0 && !strings.HasPrefix(l.hosts[0], "|") {
			e.Host = l.hosts[0]
		}
		out = append(out, e)
	}
	return out, nil
}

// RemoveTrust implements [pfs.ManagedTrustProvider]. It rewrites the first
// file through a temporary file and a rename and leaves every other line,
// comments included, as it was. Removing a read-only entry fails with an
// error that matches fs.ErrPermission.
func (k *KnownHosts) RemoveTrust(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	files, err := k.paths()
	if err != nil {
		return err
	}
	khMu.Lock()
	defer khMu.Unlock()
	lines, err := readLines(files[0])
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for i, l := range lines {
		if l.key == nil || entryID(l) != id {
			continue
		}
		if l.marker != "" {
			return fmt.Errorf("sftp: known_hosts entry %s is read-only (@%s): %w", id, l.marker, pfs.ErrPermission)
		}
		return writeAtomic(files[0], render(slices.Delete(lines, i, i+1)))
	}
	return fmt.Errorf("sftp: known_hosts entry %q: %w", id, pfs.ErrNotExist)
}
