//go:build live

// Live checks against real SMB servers, run by hand with make live-smb.
// They are not part of make check or make integration and are never run by
// automation. Set SMB_LIVE_URLS to a comma-separated list of smb:// URLs.
// Each delivery of the client adds checks here: D0 connects, D1 negotiates,
// D2 walks and reads shares that allow anonymous access, D3 logs in with
// SMB_LIVE_USER and SMB_LIVE_PASSWORD (passed as fs.StaticCredentials, never
// in a URL) and checks that a wrong password gives ErrAuth.

package smb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

const liveDialTimeout = 5 * time.Second

// liveURLs returns the URLs in SMB_LIVE_URLS, or skips the test.
func liveURLs(t *testing.T) []*url.URL {
	t.Helper()
	raw := os.Getenv("SMB_LIVE_URLS")
	if raw == "" {
		t.Skip("SMB_LIVE_URLS is not set")
	}
	var out []*url.URL
	for s := range strings.SplitSeq(raw, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		u, err := url.Parse(s)
		if err != nil {
			// The error text could echo a password; report the position only.
			t.Fatalf("SMB_LIVE_URLS entry %d does not parse", len(out)+1)
		}
		if !strings.EqualFold(u.Scheme, "smb") || u.Hostname() == "" {
			t.Fatalf("SMB_LIVE_URLS entry %d: want smb://host[:port]/...", len(out)+1)
		}
		out = append(out, u)
	}
	return out
}

// liveAddr returns host:port for u, with port 445 when the URL has none.
func liveAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "445"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// TestLiveConnect checks that each server accepts a TCP connection on its
// SMB port. Test names and logs carry host, port and path, never user info
// or query.
func TestLiveConnect(t *testing.T) {
	t.Parallel()
	for _, u := range liveURLs(t) {
		addr := liveAddr(u)
		t.Run(addr+u.EscapedPath(), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), liveDialTimeout)
			defer cancel()
			start := time.Now()
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatalf("connect %s: %v", addr, err)
			}
			elapsed := time.Since(start)
			remote := c.RemoteAddr().String()
			if err := c.Close(); err != nil {
				t.Errorf("close %s: %v", addr, err)
			}
			t.Logf("%-28s connected to %-28s in %v", addr, remote, elapsed.Round(time.Microsecond))
		})
	}
}

// TestLiveNegotiate reports what each server selects when offered every
// dialect, cipher and signing algorithm. It sends only NEGOTIATE, so no
// credentials leave the machine.
func TestLiveNegotiate(t *testing.T) {
	t.Parallel()
	for _, u := range liveURLs(t) {
		addr := liveAddr(u)
		t.Run(addr+u.EscapedPath(), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), liveDialTimeout)
			defer cancel()
			n, err := probe(ctx, addr, u.Hostname(), nil)
			if err != nil {
				t.Fatalf("negotiate %s: %v", addr, err)
			}
			t.Logf("%-28s dialect %-5v cipher %-11s signing %-11s signing-required %-5v encryption %-5v "+
				"max read %d write %d transact %d caps %#08x token %d B",
				addr, n.Dialect, wire.CipherName(n.Cipher), wire.SigningName(n.SigningAlgorithm), n.SigningRequired(),
				n.SupportsEncryption(), n.MaxReadSize, n.MaxWriteSize, n.MaxTransactSize, n.ServerCapabilities, len(n.GSSToken))
		})
	}
}

// Limits of the guest walk, so a large library stays quick to check.
const (
	liveWalkEntries = 5000
	liveWalkTimeout = 2 * time.Minute
	liveSums        = 2
)

// errWalkDone stops the walk at liveWalkEntries.
var errWalkDone = errors.New("walk limit reached")

// TestLiveGuestRead logs in anonymously to each URL that names a share and
// has no user, walks up to liveWalkEntries entries, and prints the SHA-256
// of the first two .flac files (or other files, if there are no FLACs) so
// they can be compared with the NFS and SFTP sums. A share that refuses
// anonymous access is skipped.
func TestLiveGuestRead(t *testing.T) {
	t.Parallel()
	for _, u := range liveURLs(t) {
		addr := liveAddr(u)
		t.Run(addr+u.EscapedPath(), func(t *testing.T) {
			t.Parallel()
			if u.User != nil || strings.Trim(u.Path, "/") == "" {
				t.Skip("needs a share and no user name")
			}
			ctx, cancel := context.WithTimeout(t.Context(), liveWalkTimeout)
			defer cancel()
			clean := url.URL{Scheme: "smb", Host: u.Host, Path: u.Path}
			start := time.Now()
			f, err := Dial(ctx, clean.String())
			if errors.Is(err, ErrAuth) || errors.Is(err, fs.ErrNotExist) {
				t.Skipf("%s: anonymous access refused: %v", addr, err)
			}
			if err != nil {
				t.Fatalf("dial %s: %v", addr, err)
			}
			defer func() { _ = f.Close() }()
			liveWalk(ctx, t, f, addr, time.Since(start))
		})
	}
}

// liveCredentials returns the credentials in SMB_LIVE_USER and
// SMB_LIVE_PASSWORD, or skips the test. SMB_LIVE_USER may be DOMAIN;user.
func liveCredentials(t *testing.T) pfs.Credentials {
	t.Helper()
	user := os.Getenv("SMB_LIVE_USER")
	if user == "" {
		t.Skip("SMB_LIVE_USER is not set")
	}
	domain, user := splitUser(user)
	return pfs.Credentials{Username: user, Domain: domain, Password: os.Getenv("SMB_LIVE_PASSWORD")}
}

// TestLiveUserRead logs in to each URL that names a share with the
// SMB_LIVE_USER credentials, reports dialect, signing and encryption, and
// walks and prints checksums as TestLiveGuestRead does. The URL's query is
// kept, so ?encrypt=true checks that the server can encrypt. Then it dials
// once more with a wrong password, which must fail with ErrAuth after two
// credentials requests: the wrong answer, then the provider giving up.
func TestLiveUserRead(t *testing.T) {
	t.Parallel()
	creds := liveCredentials(t)
	for _, u := range liveURLs(t) {
		addr := liveAddr(u)
		t.Run(addr+u.EscapedPath(), func(t *testing.T) {
			t.Parallel()
			if strings.Trim(u.Path, "/") == "" {
				t.Skip("needs a share")
			}
			ctx, cancel := context.WithTimeout(t.Context(), liveWalkTimeout)
			defer cancel()
			clean := url.URL{Scheme: "smb", Host: u.Host, Path: u.Path, RawQuery: u.RawQuery}
			start := time.Now()
			// WithUser skips the anonymous attempt, so the user login runs
			// even on shares that allow anonymous access.
			asUser := WithUser(creds.Username, creds.Domain)
			f, err := Dial(ctx, clean.String(), asUser, pfs.WithCredentials(pfs.StaticCredentials(creds)))
			if err != nil {
				t.Fatalf("dial %s as %s: %v", addr, creds.Username, err)
			}
			defer func() { _ = f.Close() }()
			s := f.c.sess
			t.Logf("%-28s dialect %v, signed %v (algorithm %d), guest %v, anonymous %v", addr,
				f.c.conn.Negotiated().Dialect, s.Signed(), s.SigningAlgorithm, s.IsGuest(), s.IsAnonymous())
			t.Logf("%-28s cipher %s, session encrypted %v, share encrypted %v", addr,
				wire.CipherName(s.Cipher), s.Encrypted, f.c.tree.Encrypted)
			if !s.Signed() {
				t.Errorf("%s: user session is not signed", addr)
			}
			liveWalk(ctx, t, f, addr, time.Since(start))

			bad := creds
			bad.Password += "-wrong"
			var asked atomic.Int32
			provider := pfs.CredentialsFunc(func(_ context.Context, req pfs.CredentialRequest) (pfs.Credentials, error) {
				asked.Add(1)
				if req.Attempt > 1 {
					return pfs.Credentials{}, pfs.ErrNoCredentials
				}
				return bad, nil
			})
			_, err = Dial(ctx, clean.String(), asUser, pfs.WithCredentials(provider))
			t.Logf("%-28s wrong password: %v (%d credentials requests)", addr, err, asked.Load())
			if !errors.Is(err, ErrAuth) || asked.Load() != 2 {
				t.Errorf("%s: wrong password gave %v after %d requests, want ErrAuth after 2 (one answer, one give-up)", addr, err, asked.Load())
			}
		})
	}
}

// liveWalk walks f up to liveWalkEntries entries and logs the SHA-256 of
// the first liveSums files, FLACs first.
func liveWalk(ctx context.Context, t *testing.T, f *FS, addr string, dialed time.Duration) {
	t.Helper()
	var files, dirs int
	var flacs, others []string
	start := time.Now()
	err := fs.WalkDir(f, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Logf("%s: %v", p, err)
			return nil
		}
		if files+dirs >= liveWalkEntries {
			return errWalkDone
		}
		switch {
		case d.IsDir():
			dirs++
		case d.Type().IsRegular():
			files++
			if strings.EqualFold(pathExt(p), ".flac") {
				flacs = append(flacs, p)
			} else {
				others = append(others, p)
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, errWalkDone) {
		t.Fatalf("walk: %v", err)
	}
	t.Logf("%-28s dial %v, walked %d dirs and %d files in %v", addr,
		dialed.Round(time.Millisecond), dirs, files, time.Since(start).Round(time.Millisecond))
	for _, p := range append(flacs, others...)[:min(liveSums, len(flacs)+len(others))] {
		sum, n, elapsed, err := liveSum(ctx, f, p)
		if err != nil {
			t.Errorf("read %s: %v", p, err)
			continue
		}
		t.Logf("%-28s sha256 %s  %s (%d bytes, %v)", addr, sum, p, n, elapsed.Round(time.Millisecond))
	}
}

func pathExt(p string) string {
	if i := strings.LastIndexByte(p, '.'); i >= 0 && !strings.Contains(p[i:], "/") {
		return p[i:]
	}
	return ""
}

// liveSum reads name sequentially and returns its SHA-256.
func liveSum(ctx context.Context, f *FS, name string) (string, int64, time.Duration, error) {
	start := time.Now()
	file, err := f.OpenContext(ctx, name)
	if err != nil {
		return "", 0, 0, err
	}
	defer func() { _ = file.Close() }()
	h := sha256.New()
	buf := make([]byte, 64<<10)
	var n int64
	for {
		k, err := file.ReadContext(ctx, buf)
		h.Write(buf[:k])
		n += int64(k)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", n, 0, err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), n, time.Since(start), nil
}
