package fs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// pinStore is the file-backed [ManagedTrustProvider] of [NewPinStore].
type pinStore struct {
	path string
	ask  TrustProvider

	mu sync.Mutex // serializes access to the file
}

// NewPinStore returns a [ManagedTrustProvider] that keeps accepted server
// fingerprints in the file at path, one "host fingerprint type" line per
// entry. Blank lines and # comments are kept when the file is rewritten.
//
// Trust accepts a request whose host and fingerprint are in the file. For
// any other it sets Changed if the file has a different pin for the host,
// then calls ask (nil declines); if ask accepts, the pin is appended, and
// older pins of the host stay until RemoveTrust deletes them. The file is
// created with mode 0600 and its directory with 0700. It is read again on
// every call, so edits by other processes are seen; calls on one store are
// serialized. Hosts are compared as host or host:port, ignoring case.
func NewPinStore(path string, ask TrustProvider) ManagedTrustProvider {
	return &pinStore{path: path, ask: ask}
}

// pinHost returns the key under which u is stored: its host and port.
func pinHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// pinLine is one line of the file.
type pinLine struct {
	text  string
	entry *TrustEntry // nil for comments, blanks and malformed lines
}

func parsePinLine(text string) pinLine {
	l := pinLine{text: text}
	f := strings.Fields(text)
	if len(f) != 3 || strings.HasPrefix(f[0], "#") {
		return l
	}
	l.entry = &TrustEntry{ID: strings.Join(f, " "), Host: strings.ToLower(f[0]), Fingerprint: f[1], Type: f[2]}
	return l
}

// read returns the lines of the file; a missing file has none.
func (s *pinStore) read() ([]pinLine, error) {
	b, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("fs: pin store: %w", err)
	}
	var lines []pinLine
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		lines = append(lines, parsePinLine(sc.Text()))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("fs: pin store %q: %w", s.path, err)
	}
	return lines, nil
}

// TrustEntries implements [ManagedTrustProvider].
func (s *pinStore) TrustEntries(ctx context.Context) ([]TrustEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lines, err := s.read()
	if err != nil {
		return nil, err
	}
	var out []TrustEntry
	for _, l := range lines {
		if l.entry != nil {
			out = append(out, *l.entry)
		}
	}
	return out, nil
}

// Trust implements [TrustProvider].
func (s *pinStore) Trust(ctx context.Context, req TrustRequest) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	host := pinHost(req.URL)
	if host == "" || strings.ContainsAny(host, " \t\r\n") || req.Fingerprint == "" {
		return false, fmt.Errorf("fs: pin store: request has no usable host or fingerprint: %w", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lines, err := s.read()
	if err != nil {
		return false, err
	}
	for _, l := range lines {
		e := l.entry
		if e == nil || e.Host != host {
			continue
		}
		if e.Fingerprint == req.Fingerprint {
			return true, nil
		}
		req.Changed = true
	}
	if s.ask == nil {
		return false, nil
	}
	// The mutex stays held while the application answers, which keeps two
	// prompts for one store from racing to write the same pin.
	ok, err := s.ask.Trust(ctx, req)
	if err != nil || !ok {
		return false, err
	}
	typ := strings.Join(strings.Fields(req.Type), "")
	if typ == "" {
		typ = "x509"
	}
	if err := s.appendPin(lines, host, req.Fingerprint, typ); err != nil {
		return false, err
	}
	return true, nil
}

func (s *pinStore) appendPin(lines []pinLine, host, fp, typ string) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("fs: pin store: %w", err)
	}
	f, err := os.OpenFile(s.path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("fs: pin store: %w", err)
	}
	line := host + " " + fp + " " + typ + "\n"
	if st, err := f.Stat(); err == nil && st.Size() > 0 && len(lines) > 0 && !s.endsWithNewline(f, st.Size()) {
		line = "\n" + line
	}
	_, werr := f.WriteString(line) // one write, so appends of other processes don't interleave
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("fs: pin store: %w", werr)
	}
	return nil
}

func (s *pinStore) endsWithNewline(f *os.File, size int64) bool {
	var b [1]byte
	if _, err := f.ReadAt(b[:], size-1); err != nil {
		return true
	}
	return b[0] == '\n'
}

// RemoveTrust implements [ManagedTrustProvider]. It rewrites the file through
// a temporary file and a rename, so a reader never sees a partial file.
func (s *pinStore) RemoveTrust(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lines, err := s.read()
	if err != nil {
		return err
	}
	var out bytes.Buffer
	found := false
	for _, l := range lines {
		if l.entry != nil && l.entry.ID == id {
			found = true
			continue
		}
		out.WriteString(l.text)
		out.WriteByte('\n')
	}
	if !found {
		return fmt.Errorf("fs: trust entry %q: %w", id, ErrNotExist)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".tmp*") // mode 0600
	if err != nil {
		return fmt.Errorf("fs: pin store: %w", err)
	}
	name := tmp.Name()
	_, err = tmp.Write(out.Bytes())
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, s.path)
	}
	if err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("fs: pin store: %w", err)
	}
	return nil
}
