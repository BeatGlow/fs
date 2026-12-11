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

	"github.com/BeatGlow/fs"
)

// OpenSSHKnownHosts is the user's OpenSSH known_hosts file. The default list
// reads it and never writes to it.
const OpenSSHKnownHosts = "~/.ssh/known_hosts"

// AppKnownHostsFile is the name of the application's known_hosts file in the
// library's config directory ([fs.ConfigDir] or [fs.WithConfigDir]).
const AppKnownHostsFile = "ssh_known_hosts"

// khMu serializes the file operations of known_hosts in the process. It is
// never held while the application's trust prompt runs, so a prompt that
// waits for a person cannot block dials to hosts that are already known.
var khMu sync.Mutex

// askMu guards askGates.
var askMu sync.Mutex

// askGates holds one gate per host address that is being asked about, so two
// connections to one unknown host show one prompt, not two.
var askGates = map[string]chan struct{}{}

// lockAsk waits for the gate of addr, or for ctx. The returned function
// releases the gate.
func lockAsk(ctx context.Context, addr string) (func(), error) {
	for {
		askMu.Lock()
		g, busy := askGates[addr]
		if !busy {
			g = make(chan struct{})
			askGates[addr] = g
			askMu.Unlock()
			return func() {
				askMu.Lock()
				delete(askGates, addr)
				askMu.Unlock()
				close(g)
			}, nil
		}
		askMu.Unlock()
		select {
		case <-g:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// KnownHosts is a [fs.ManagedTrustProvider] over OpenSSH known_hosts files.
// See sftp.KnownHosts for the documented behavior.
type KnownHosts struct {
	files []string
	ask   fs.TrustProvider

	// def is true for the default list: the application's file first, then
	// the user's OpenSSH file, which is only read.
	def bool
}

var _ fs.ManagedTrustProvider = (*KnownHosts)(nil)

// NewKnownHosts returns a [KnownHosts] over files. The first file is the one
// that is created, appended to and rewritten; the others are only read. An
// empty list is the default list of [NewDefaultKnownHosts] without an
// application file, which can read ~/.ssh/known_hosts but records nothing.
// A nil ask declines every key that the files do not list.
func NewKnownHosts(files []string, ask fs.TrustProvider) *KnownHosts {
	if len(files) == 0 {
		return NewDefaultKnownHosts("", ask)
	}
	return &KnownHosts{files: slices.Clone(files), ask: ask}
}

// NewDefaultKnownHosts returns the default list: app, the application's own
// file, which receives new and changed keys, then ~/.ssh/known_hosts, which
// is read and never written. A missing file is skipped, and app is created
// only when a key is recorded. An empty app means there is no config
// directory: recording a key then fails. A nil ask declines every key that
// the files do not list.
func NewDefaultKnownHosts(app string, ask fs.TrustProvider) *KnownHosts {
	return &KnownHosts{files: []string{app, OpenSSHKnownHosts}, ask: ask, def: true}
}

// errNoConfigDir is returned when the default list has to record a key but
// no config directory is known.
var errNoConfigDir = errors.New("sftp: known_hosts: no config directory to record host keys in")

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

// paths returns the files in order; the first is the one that is written.
func (k *KnownHosts) paths() ([]string, error) {
	out := make([]string, len(k.files))
	for i, f := range k.files {
		var p string
		var err error
		if k.def && i == 0 && f == "" {
			// No application file: nothing matches it and recording fails.
			p = ""
		} else {
			p, err = expandHome(f)
		}
		if err != nil {
			return nil, err
		}
		out[i] = p
	}
	return out, nil
}

// readable returns the files to read keys from. A given list is returned as
// it is, so a missing file is an error as before. In the default list the
// files that do not exist are left out.
func (k *KnownHosts) readable(files []string) []string {
	if !k.def {
		return files
	}
	var out []string
	for _, f := range files {
		if f == "" {
			continue
		}
		if _, err := os.Stat(f); err == nil {
			out = append(out, f)
		}
	}
	return out
}

// verify checks key for every spelling of addr (see [candidates]) and merges
// the answers: a revoked key under any spelling is revoked, a key that any
// spelling lists is known, and a host that any spelling lists with other
// keys is changed, with the keys of all spellings. Only when no spelling
// matches is the host unknown. In the default list the application's file is
// authoritative: when it lists the host under any spelling, only it decides.
// A revoked key is refused wherever it is marked. The caller holds khMu.
func (k *KnownHosts) verify(files []string, addr string, key ssh.PublicKey) error {
	cands := candidates(addr)
	all, err := checkAll(k.readable(files), cands, key)
	if err != nil {
		return err
	}
	for _, e := range all {
		var re *knownhosts.RevokedError
		if errors.As(e, &re) {
			return e
		}
	}
	if k.def && len(files) > 1 {
		if _, serr := os.Stat(files[0]); serr == nil {
			app, err := checkAll(files[:1], cands, key)
			if err != nil {
				return err
			}
			// The application's file is authoritative for a host it lists
			// under any spelling: once the user accepted a changed key
			// there, the old key that ~/.ssh/known_hosts still holds is no
			// longer accepted.
			if slices.ContainsFunc(app, listsHost) {
				return merge(app)
			}
		}
	}
	return merge(all)
}

// checkAll checks key against the files for each candidate spelling.
func checkAll(files, cands []string, key ssh.PublicKey) ([]error, error) {
	check, err := knownhosts.New(files...)
	if err != nil {
		return nil, fmt.Errorf("sftp: known_hosts: %w", err)
	}
	out := make([]error, len(cands))
	for i, c := range cands {
		out[i] = check(c, probeRemote, key)
	}
	return out, nil
}

// listsHost reports whether a check result shows that the file lists the
// host: it lists the key, or other keys.
func listsHost(err error) bool {
	var ke *knownhosts.KeyError
	return err == nil || (errors.As(err, &ke) && len(ke.Want) > 0)
}

// merge combines the results for the spellings of one host: a key that any
// spelling lists is known, and a host that a spelling lists with other keys
// is changed, with the keys of all spellings. Only when no spelling matches
// is the host unknown.
func merge(results []error) error {
	var (
		listed bool
		other  error
		want   []knownhosts.KnownKey
		first  error
	)
	for _, err := range results {
		var ke *knownhosts.KeyError
		switch {
		case err == nil:
			listed = true
		case errors.As(err, &ke):
			if first == nil {
				first = err
			}
			for _, w := range ke.Want {
				if !slices.ContainsFunc(want, func(x knownhosts.KnownKey) bool { return x.Filename == w.Filename && x.Line == w.Line }) {
					want = append(want, w)
				}
			}
		case other == nil:
			other = err
		}
	}
	switch {
	case other != nil:
		return other
	case listed:
		return nil
	case len(want) > 0:
		return &knownhosts.KeyError{Want: want}
	}
	return first
}

// Revoked reports whether a file marks key as revoked for addr. It is false
// when the files cannot be read.
func (k *KnownHosts) Revoked(addr string, key ssh.PublicKey) bool {
	files, err := k.paths()
	if err != nil {
		return false
	}
	khMu.Lock()
	defer khMu.Unlock()
	var re *knownhosts.RevokedError
	return errors.As(k.verify(files, addr, key), &re)
}

// classify turns a failed check into a [*HostKeyError], or an error when the
// check itself failed.
func classify(err error, addr string, key ssh.PublicKey) (*HostKeyError, error) {
	he := &HostKeyError{Host: addr, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}
	var ke *knownhosts.KeyError
	var re *knownhosts.RevokedError
	switch {
	case errors.As(err, &re):
		he.Revoked = true
	case errors.As(err, &ke):
		he.Changed = len(ke.Want) > 0
		for _, w := range ke.Want {
			he.Known = append(he.Known, ssh.FingerprintSHA256(w.Key))
			he.Lines = append(he.Lines, fmt.Sprintf("%s:%d", w.Filename, w.Line))
		}
	default:
		return nil, fmt.Errorf("sftp: known_hosts: %w", err)
	}
	return he, nil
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

// asciiLower lowercases A-Z only. Unicode case folding would map characters
// such as the Kelvin sign to ASCII letters and make two hosts one.
func asciiLower(h string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, h)
}

// normHost lowercases a host name (ASCII only) and drops one trailing dot,
// so NAS.local, nas.local. and nas.local are one host. New entries are
// written in this form.
func normHost(h string) string {
	return strings.TrimSuffix(asciiLower(h), ".")
}

// candidates returns the spellings of addr (host:port) to look up, because
// existing entries may have been written in any of them: as given, normalised,
// lowercased, and normalised with a trailing dot. Duplicates are left out.
func candidates(addr string) []string {
	h, port, err := net.SplitHostPort(addr)
	if err != nil {
		h, port = addr, ""
	}
	var out []string
	for _, x := range []string{h, normHost(h), asciiLower(h), normHost(h) + "."} {
		c := x
		if port != "" {
			c = net.JoinHostPort(x, port)
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// normAddr applies normHost to the host of a host:port address.
func normAddr(addr string) string {
	h, port, err := net.SplitHostPort(addr)
	if err != nil {
		return normHost(addr)
	}
	return net.JoinHostPort(normHost(h), port)
}

var probeRemote = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}

// Trust implements [fs.TrustProvider]. A key that a file lists for the host
// is accepted without asking. Otherwise Trust asks, and on acceptance
// records the key: an unknown host gets a new hashed line, a changed key
// replaces the lines of that host. A decline is a [*HostKeyError].
func (k *KnownHosts) Trust(ctx context.Context, req fs.TrustRequest) (bool, error) {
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
	he, err := k.lookup(files, addr, key)
	if he == nil {
		return err == nil, err
	}
	if he.Revoked || k.ask == nil {
		return false, he
	}
	release, err := lockAsk(ctx, normAddr(addr))
	if err != nil {
		return false, err
	}
	defer release()
	// Another connection may have recorded the key while this one waited.
	if he, err = k.lookup(files, addr, key); he == nil {
		return err == nil, err
	}
	if he.Revoked {
		return false, he
	}
	req.Type, req.Fingerprint, req.Changed = key.Type(), he.Fingerprint, he.Changed
	req.Reason = "unknown host key"
	if he.Changed {
		req.Reason = "host key changed"
	}
	// No lock is held while the application decides.
	ok, err := k.ask.Trust(ctx, req)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, he
	}
	khMu.Lock()
	defer khMu.Unlock()
	// Read the file again: it may have changed during the prompt.
	cur, err := k.check(files, addr, key)
	if err != nil {
		return false, err
	}
	if cur == nil {
		return true, nil
	}
	if cur.Changed && (!he.Changed || !slices.Equal(cur.Known, he.Known)) {
		// The answer was for another situation than the one on file now.
		// Never turn consent to a new host into consent to replace a key.
		return false, cur
	}
	he = cur
	if he.Revoked {
		return false, he
	}
	if err := ensureFile(files[0]); err != nil {
		return false, fmt.Errorf("sftp: recording host key: %w", err)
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

// lookup checks key under khMu. A nil HostKeyError and nil error mean a file
// lists the key.
func (k *KnownHosts) lookup(files []string, addr string, key ssh.PublicKey) (*HostKeyError, error) {
	khMu.Lock()
	defer khMu.Unlock()
	return k.check(files, addr, key)
}

// check is lookup for a caller that holds khMu.
func (k *KnownHosts) check(files []string, addr string, key ssh.PublicKey) (*HostKeyError, error) {
	if !k.def {
		if err := ensureFile(files[0]); err != nil {
			return nil, fmt.Errorf("sftp: known_hosts: %w", err)
		}
	}
	err := k.verify(files, addr, key)
	if err == nil {
		return nil, nil
	}
	he, cerr := classify(err, addr, key)
	if cerr != nil {
		return nil, cerr
	}
	return he, nil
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
	cands := candidates(addr)
	if k.def && len(files) > 1 {
		// The application's file is authoritative for the hosts it lists.
		if _, err := os.Stat(files[0]); err == nil {
			if algs := algorithms(files[:1], cands); algs != nil {
				return algs
			}
		}
	}
	return algorithms(k.readable(files), cands)
}

// algorithms returns the union over the spellings of the algorithms that fit
// the keys the files list.
func algorithms(files, cands []string) []string {
	check, err := knownhosts.New(files...)
	if err != nil {
		return nil
	}
	var out []string
	for _, c := range cands {
		for _, a := range knownAlgorithms(check, c) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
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
	if path == "" {
		// The default list without a config directory has no file.
		return nil, os.ErrNotExist
	}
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
// exactly, under any spelling of it. Wildcard and negated patterns never
// match, so rewriting a file leaves them alone.
func matchHost(pattern, addr string) bool {
	return slices.ContainsFunc(candidates(addr), func(c string) bool { return matchOne(pattern, c) })
}

func matchOne(pattern, addr string) bool {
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
	h := knownhosts.HashHostname(knownhosts.Normalize(normAddr(addr)))
	return h + " " + strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
}

func ensureFile(name string) error {
	if name == "" {
		return errNoConfigDir
	}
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

// TrustEntries implements [fs.ManagedTrustProvider]: one entry per key line
// of the first file. Host is the line's first host pattern, or "" when the
// line is hashed. Lines with @revoked or @cert-authority are listed with an
// ID that starts with "R" and cannot be removed.
func (k *KnownHosts) TrustEntries(ctx context.Context) ([]fs.TrustEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	files, err := k.paths()
	if err != nil {
		return nil, err
	}
	khMu.Lock()
	defer khMu.Unlock()
	if !k.def {
		if err := ensureFile(files[0]); err != nil {
			return nil, fmt.Errorf("sftp: known_hosts: %w", err)
		}
	}
	lines, err := readLines(files[0])
	if k.def && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []fs.TrustEntry
	for _, l := range lines {
		if l.key == nil {
			continue
		}
		e := fs.TrustEntry{ID: entryID(l), Type: l.key.Type(), Fingerprint: ssh.FingerprintSHA256(l.key)}
		if len(l.hosts) > 0 && !strings.HasPrefix(l.hosts[0], "|") {
			e.Host = l.hosts[0]
		}
		out = append(out, e)
	}
	return out, nil
}

// RemoveTrust implements [fs.ManagedTrustProvider]. It rewrites the first
// file through a temporary file and a rename and leaves every other line,
// comments included, as it was. Removing a read-only entry fails with an
// error that matches [fs.ErrPermission].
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
			return fmt.Errorf("sftp: known_hosts entry %s is read-only (@%s): %w", id, l.marker, fs.ErrPermission)
		}
		return writeAtomic(files[0], render(slices.Delete(lines, i, i+1)))
	}
	return fmt.Errorf("sftp: known_hosts entry %q: %w", id, fs.ErrNotExist)
}
