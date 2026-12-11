//go:build live

// Live checks against real SMB servers, run by hand with make live-smb.
// They are not part of make check or make integration and are never run by
// automation. Set SMB_LIVE_URLS to a comma-separated list of smb:// URLs.
// Each delivery of the client adds checks here: D0 connects, D1 negotiates,
// D2 walks and reads shares that allow anonymous access, D3 logs in with
// SMB_LIVE_USER and SMB_LIVE_PASSWORD (passed as fs.StaticCredentials, never
// in a URL) and checks that a wrong password gives ErrAuth, D6 lists the
// shares of each host (and, with SMB_LIVE_DISCOVER=1, of every SMB server
// package discover finds), and D7, with SMB_LIVE_LONGREAD set to a file path
// below the first URL, reads that file slowly for SMB_LIVE_LONGREAD_TIME
// (default 2m) while the user restarts the server or drops the network.
// TestLiveBench, with SMB_LIVE_BENCH set, times a full walk and tag reads of
// audio files (make live-smb-bench).

package smb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	gofs "io/fs"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// liveDialTimeout bounds TestLiveConnect and TestLiveNegotiate, name lookup
// included. macOS takes about 5 s to resolve some .local names (seen with
// volumio.local), so a 5 s deadline failed there before the client sent
// anything.
const liveDialTimeout = 15 * time.Second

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
			// Guest access is unsigned, which Dial refuses unless told otherwise.
			f, err := Dial(ctx, clean.String(), WithAllowUnsigned(), WithDialects("all"))
			if errors.Is(err, ErrAuth) || errors.Is(err, gofs.ErrNotExist) {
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
func liveCredentials(t *testing.T) fs.Credentials {
	t.Helper()
	user := os.Getenv("SMB_LIVE_USER")
	if user == "" {
		t.Skip("SMB_LIVE_USER is not set")
	}
	domain, user := splitUser(user)
	return fs.Credentials{Username: user, Domain: domain, Password: os.Getenv("SMB_LIVE_PASSWORD")}
}

// TestLiveUserRead logs in to each URL that names a share with the
// SMB_LIVE_USER credentials, reports dialect, signing and encryption, and
// walks and prints checksums as TestLiveGuestRead does. The URL's query is
// kept, so ?encrypt=off or ?encrypt=on can be checked too. Then it dials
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
			f, err := Dial(ctx, clean.String(), asUser, fs.WithCredentials(fs.StaticCredentials(creds)), WithDialects("all"))
			if err != nil {
				t.Fatalf("dial %s as %s: %v", addr, creds.Username, err)
			}
			defer func() { _ = f.Close() }()
			s := f.c.cur.sess
			t.Logf("%-28s dialect %v, signed %v (algorithm %d), guest %v, anonymous %v", addr,
				f.c.cur.conn.Negotiated().Dialect, s.Signed(), s.SigningAlgorithm, s.IsGuest(), s.IsAnonymous())
			t.Logf("%-28s cipher %s, session encrypted %v, share encrypted %v", addr,
				wire.CipherName(s.Cipher), s.Encrypted, f.c.cur.tree.Encrypted)
			if !s.Signed() {
				t.Errorf("%s: user session is not signed", addr)
			}
			liveWalk(ctx, t, f, addr, time.Since(start))

			bad := creds
			bad.Password += "-wrong"
			var asked atomic.Int32
			provider := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
				asked.Add(1)
				if req.Attempt > 1 {
					return fs.Credentials{}, fs.ErrNoCredentials
				}
				return bad, nil
			})
			_, err = Dial(ctx, clean.String(), asUser, fs.WithCredentials(provider), WithDialects("all"))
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
	err := gofs.WalkDir(f, ".", func(p string, d gofs.DirEntry, err error) error {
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

// TestLiveShares opens each host of SMB_LIVE_URLS without a share and
// lists its shares: anonymously first (the provider, with the
// SMB_LIVE_USER credentials when set, is asked only if the server
// refuses), then as SMB_LIVE_USER. It reads one directory of the first
// share listed.
func TestLiveShares(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, u := range liveURLs(t) {
		if seen[u.Host] {
			continue
		}
		seen[u.Host] = true
		host := url.URL{Scheme: "smb", Host: u.Host, Path: "/"}
		t.Run(liveAddr(u), func(t *testing.T) {
			t.Parallel()
			var opts []fs.OpenOption
			creds, haveCreds := liveCredentialsIfSet()
			if haveCreds {
				opts = append(opts, fs.WithCredentials(fs.StaticCredentials(creds)))
			}
			liveListShares(t, host.String(), "default", opts...)
			if haveCreds {
				liveListShares(t, host.String(), "as user", WithUser(creds.Username, creds.Domain), opts[0])
			}
		})
	}
}

// TestLiveDiscoverShares scans the network with package discover and lists
// the shares of every SMB server it finds. It runs only with
// SMB_LIVE_DISCOVER=1, since it sends discovery traffic to the whole local
// network.
func TestLiveDiscoverShares(t *testing.T) {
	if os.Getenv("SMB_LIVE_DISCOVER") != "1" {
		t.Skip("SMB_LIVE_DISCOVER is not 1")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	servers, err := discover.Scan(ctx, 8*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var opts []fs.OpenOption
	if creds, ok := liveCredentialsIfSet(); ok {
		opts = append(opts, fs.WithCredentials(fs.StaticCredentials(creds)))
	}
	n := 0
	for _, s := range servers {
		if s.Type() != kind {
			_ = s.Close()
			continue
		}
		n++
		info := s.Info()
		t.Logf("found %q at %s %v", info.Name, s.URL(), info.Addrs)
		// Connect to the address that answered, as a discovered Server
		// does, instead of resolving the URL's .local name (which took 5 s
		// for volumio.local on macOS).
		dial := opts[:len(opts):len(opts)]
		if len(info.Addrs) > 0 {
			dial = append(dial, fs.WithAddress(info.Addrs[0].Addr()))
		}
		liveListShares(t, s.URL().String(), "discovered", dial...)
		_ = s.Close()
	}
	if n == 0 {
		t.Error("no SMB server found")
	}
}

// liveCredentialsIfSet is liveCredentials without the skip.
func liveCredentialsIfSet() (fs.Credentials, bool) {
	user := os.Getenv("SMB_LIVE_USER")
	if user == "" {
		return fs.Credentials{}, false
	}
	domain, user := splitUser(user)
	return fs.Credentials{Username: user, Domain: domain, Password: os.Getenv("SMB_LIVE_PASSWORD")}, true
}

// liveListShares dials rawURL (a URL without a share), logs its shares and
// lists the root of the first one.
func liveListShares(t *testing.T, rawURL, label string, opts ...fs.OpenOption) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	start := time.Now()
	f, err := Dial(ctx, rawURL, append(opts[:len(opts):len(opts)], WithAllowUnsigned(), WithDialects("all"))...)
	if _, haveCreds := liveCredentialsIfSet(); err != nil && !haveCreds && errors.Is(err, ErrAuth) {
		// Without credentials a server that refuses anonymous access is
		// right to; report it, but it is no failure of the client.
		t.Logf("%s %s: needs credentials: %v", rawURL, label, err)
		return
	}
	if err != nil {
		t.Errorf("%s %s: dial: %v", rawURL, label, err)
		return
	}
	defer func() { _ = f.Close() }()
	ents, err := f.ReadDirContext(ctx, ".")
	if err != nil {
		t.Errorf("%s %s: share list: %v", rawURL, label, err)
		return
	}
	f.c.mu.Lock()
	weak := f.c.cur.weak
	f.c.mu.Unlock()
	t.Logf("%-28s %-10s %d shares in %v (anonymous or guest session: %v)", f.c.l.host, label, len(ents), time.Since(start).Round(time.Millisecond), weak)
	for _, e := range ents {
		s, _ := mustInfo(t, e).Sys().(*Share)
		t.Logf("%-28s %-10s   %-24s type %#x  %q", f.c.l.host, label, e.Name(), s.Type, s.Remark)
	}
	if len(ents) == 0 {
		return
	}
	first := ents[0].Name()
	inner, err := f.ReadDirContext(ctx, first)
	t.Logf("%-28s %-10s   %s/: %d entries, %v", f.c.l.host, label, first, len(inner), err)
}

// TestLiveLongRead reads SMB_LIVE_LONGREAD from the first URL slowly, 64 KiB
// every 100ms from the start again at EOF, for SMB_LIVE_LONGREAD_TIME. Restart
// SMB on the server or drop Wi-Fi meanwhile: the read must go on after a
// reconnect, or fail within RetryTimeout with a clear error. It logs each
// reconnect.
func TestLiveLongRead(t *testing.T) {
	name := os.Getenv("SMB_LIVE_LONGREAD")
	if name == "" {
		t.Skip("SMB_LIVE_LONGREAD is not set")
	}
	d := 2 * time.Minute
	if s := os.Getenv("SMB_LIVE_LONGREAD_TIME"); s != "" {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			t.Fatalf("SMB_LIVE_LONGREAD_TIME: %v", err)
		}
	}
	u := liveURLs(t)[0]
	var opts []fs.OpenOption
	if creds, ok := liveCredentialsIfSet(); ok {
		opts = append(opts, fs.WithCredentials(fs.StaticCredentials(creds)))
	}
	ctx, cancel := context.WithTimeout(t.Context(), d+2*time.Minute)
	defer cancel()
	f, err := Dial(ctx, u.String(), append(opts[:len(opts):len(opts)], WithAllowUnsigned(), WithDialects("all"))...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = f.Close() }()
	file, err := f.OpenContext(ctx, name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = file.Close() }()
	r := file.(*File)
	buf := make([]byte, 64<<10)
	var total int64
	gen := f.c.cur.gen
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		start := time.Now()
		n, err := r.ReadContext(ctx, buf)
		total += int64(n)
		if errors.Is(err, io.EOF) {
			if _, err := r.SeekContext(ctx, 0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatalf("read after %d bytes: %v", total, err)
		}
		f.c.mu.Lock()
		g := f.c.cur.gen
		f.c.mu.Unlock()
		if g != gen {
			t.Logf("reconnected (connection %d) after %d bytes; that read took %v", g, total, time.Since(start).Round(time.Millisecond))
			gen = g
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("read %d bytes over %v on %d connection(s)", total, d, gen)
}

// Settings of TestLiveBench.
const (
	liveTagBytes      = 64 << 10 // read at the start and at the end of each file
	liveBenchFiles    = 300      // tag reads per pass, unless SMB_LIVE_BENCH says otherwise
	liveBenchTimeout  = 15 * time.Minute
	liveBenchProgress = 10 * time.Second
)

// liveAudioExt lists the extensions TestLiveBench reads tags from.
var liveAudioExt = map[string]bool{
	".flac": true, ".mp3": true, ".m4a": true, ".ogg": true, ".opus": true,
	".wav": true, ".aiff": true, ".aif": true, ".wv": true, ".ape": true, ".dsf": true,
}

// TestLiveBench measures what a music player does on each URL that names a
// share (and maybe a directory below it): a walk that calls Info on every
// entry, on a new FS and again on the same FS, then a tag read of up to
// SMB_LIVE_BENCH audio files (default 300): open, 64 KiB at the start, 64 KiB
// at the end, close. Files the server refuses are skipped and counted. The
// tag read runs twice over the same files; the first pass may hit the
// server's disks, the second its cache. SMB_LIVE_BENCH_SKIP passes over that
// many audio files first, so a second run can start on files the server has
// not cached yet. It runs only when
// SMB_LIVE_BENCH is set ("1" keeps the default count). The login is
// SMB_LIVE_USER when set, else a guest session.
func TestLiveBench(t *testing.T) {
	raw := os.Getenv("SMB_LIVE_BENCH")
	if raw == "" {
		t.Skip("SMB_LIVE_BENCH is not set")
	}
	count := liveBenchFiles
	if n, err := strconv.Atoi(raw); err == nil && n > 1 {
		count = n
	}
	skip := 0
	if s := os.Getenv("SMB_LIVE_BENCH_SKIP"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			t.Fatalf("SMB_LIVE_BENCH_SKIP: want a count of files, got %q", s)
		}
		skip = n
	}
	for _, u := range liveURLs(t) {
		addr := liveAddr(u)
		t.Run(addr+u.EscapedPath(), func(t *testing.T) {
			if strings.Trim(u.Path, "/") == "" {
				t.Skip("needs a share")
			}
			ctx, cancel := context.WithTimeout(t.Context(), liveBenchTimeout)
			defer cancel()
			clean := url.URL{Scheme: "smb", Host: u.Host, Path: u.Path, RawQuery: u.RawQuery}
			opts := []fs.OpenOption{WithDialects("all")}
			if creds, ok := liveCredentialsIfSet(); ok {
				opts = append(opts, WithUser(creds.Username, creds.Domain), fs.WithCredentials(fs.StaticCredentials(creds)))
			} else {
				opts = append(opts, WithAllowUnsigned())
			}
			start := time.Now()
			f, err := Dial(ctx, clean.String(), opts...)
			if err != nil {
				t.Fatalf("dial %s: %v", addr, err)
			}
			defer func() { _ = f.Close() }()
			t.Logf("%-28s dial %v, dialect %v", addr, time.Since(start).Round(time.Millisecond), f.c.cur.conn.Negotiated().Dialect)

			var audio []string
			for pass, label := range []string{"cold", "warm"} {
				w := liveBenchWalk(ctx, t, f)
				t.Logf("%-28s walk %s: %d entries (%d dirs, %d files, %d audio, %.1f GB) in %v, %.0f entries/s; %d errors",
					addr, label, w.dirs+w.files, w.dirs, w.files, len(w.audio), float64(w.bytes)/1e9, w.elapsed.Round(time.Millisecond),
					float64(w.dirs+w.files)/w.elapsed.Seconds(), w.errs)
				if pass == 0 {
					audio = w.audio
				}
			}
			audio = audio[min(skip, len(audio)):]
			if len(audio) == 0 {
				t.Logf("%-28s no audio files, no tag read", addr)
				return
			}
			for _, label := range []string{"first", "second"} {
				var r liveTagStats
				audio, r = liveBenchTags(ctx, t, f, audio, count)
				n := len(audio)
				t.Logf("%-28s tag read %s pass: %d files in %v, %.1f files/s, %.1f ms per file, slowest %v; %d unreadable files skipped",
					addr, label, n, r.elapsed.Round(time.Millisecond), float64(n)/r.elapsed.Seconds(),
					float64(r.elapsed.Microseconds())/1e3/float64(max(n, 1)), r.slowest.Round(time.Millisecond), r.errs)
			}
		})
	}
}

// liveWalkStats is what one walk of TestLiveBench saw.
type liveWalkStats struct {
	dirs, files, errs int
	bytes             int64
	elapsed           time.Duration
	audio             []string
}

// liveBenchWalk walks f in full, calling Info on every entry as a music
// library scan does, and collects the audio files in walk order.
func liveBenchWalk(ctx context.Context, t *testing.T, f *FS) liveWalkStats {
	t.Helper()
	var w liveWalkStats
	start := time.Now()
	next := start.Add(liveBenchProgress)
	err := gofs.WalkDir(f, ".", func(p string, d gofs.DirEntry, err error) error {
		if err != nil {
			w.errs++
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if now := time.Now(); now.After(next) {
			t.Logf("  ... %d entries after %v", w.dirs+w.files, now.Sub(start).Round(time.Second))
			next = now.Add(liveBenchProgress)
		}
		info, err := fs.EntryInfoContext(ctx, d)
		if err != nil {
			w.errs++
			return nil
		}
		switch {
		case d.IsDir():
			w.dirs++
		case d.Type().IsRegular():
			w.files++
			w.bytes += info.Size()
			if liveAudioExt[strings.ToLower(pathExt(p))] && info.Size() >= 2*liveTagBytes {
				w.audio = append(w.audio, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	w.elapsed = time.Since(start)
	return w
}

// liveTagStats is what one tag-read pass of TestLiveBench saw.
type liveTagStats struct {
	elapsed, slowest time.Duration
	errs             int
}

// liveBenchTags reads the first and last liveTagBytes of names until count
// reads succeed and returns the names it read. A file that fails (the
// server's permissions can refuse some) is logged, counted and skipped, so
// the time covers successful reads only.
func liveBenchTags(ctx context.Context, t *testing.T, f *FS, names []string, count int) ([]string, liveTagStats) {
	t.Helper()
	var r liveTagStats
	var read []string
	buf := make([]byte, liveTagBytes)
	for _, name := range names {
		if len(read) >= count {
			break
		}
		one := time.Now()
		err := liveTagRead(ctx, f, name, buf)
		took := time.Since(one)
		if err != nil {
			r.errs++
			if r.errs <= 3 {
				t.Logf("tag read %s: %v", name, err)
			}
			continue
		}
		r.elapsed += took
		r.slowest = max(r.slowest, took)
		read = append(read, name)
	}
	return read, r
}

// liveTagRead opens name and reads len(buf) bytes at its start and its end.
func liveTagRead(ctx context.Context, f *FS, name string, buf []byte) error {
	file, err := f.OpenContext(ctx, name)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	r := file.(*File)
	info, err := r.Stat()
	if err != nil {
		return err
	}
	if _, err := r.ReadAtContext(ctx, buf, 0); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if _, err := r.ReadAtContext(ctx, buf, max(info.Size()-int64(len(buf)), 0)); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
