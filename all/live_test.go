//go:build live

// Live check across protocols, run by hand with make live-sums. It is not part
// of make check or make integration and is never run by automation.
//
// LIVE_SUM_URLS lists base URLs, separated by spaces or newlines, that reach
// the same directory over different protocols, for example
//
//	nfs://nas/mnt/rust/media sftp://wijnand@nas/mnt/rust/media smb://wijnand@nas/media
//
// LIVE_SUM_FILES lists paths below those URLs, one per line. The test reads
// every file in full through each URL with fs.Open and fails if the sizes or
// SHA-256 sums differ. SFTP logs in with the ssh-agent's keys. SMB logs in as
// SMB_LIVE_USER (or the URL's user) with SMB_LIVE_PASSWORD, the same
// variables make live-smb uses; the password never goes in a URL. With
// neither, SMB opens a guest session.

package all_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	_ "github.com/BeatGlow/fs/all"
	"github.com/BeatGlow/fs/sftp"
	"github.com/BeatGlow/fs/smb"
)

// liveSum is one read of one file through one URL.
type liveSum struct {
	sum     string
	size    int64
	elapsed time.Duration
}

func TestLiveSums(t *testing.T) {
	urls := strings.Fields(os.Getenv("LIVE_SUM_URLS"))
	var files []string
	for line := range strings.SplitSeq(os.Getenv("LIVE_SUM_FILES"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			files = append(files, line)
		}
	}
	if len(urls) < 2 || len(files) == 0 {
		t.Skip("LIVE_SUM_URLS needs two or more URLs and LIVE_SUM_FILES one or more paths")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Minute)
	defer cancel()

	sums := make([][]liveSum, len(urls))
	for i, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			// The error text could echo a password; report the position only.
			t.Fatalf("LIVE_SUM_URLS entry %d does not parse", i+1)
		}
		label := fs.RequestURL(u).Redacted()
		start := time.Now()
		fsys, err := fs.Open(ctx, raw, liveOptions(u)...)
		if err != nil {
			t.Fatalf("open %s: %v", label, err)
		}
		t.Logf("%-6s opened in %v", u.Scheme, time.Since(start).Round(time.Millisecond))
		for _, name := range files {
			s, err := liveRead(ctx, fsys, name)
			if err != nil {
				t.Errorf("%s: read %q: %v", u.Scheme, name, err)
			}
			sums[i] = append(sums[i], s)
		}
		if c, ok := fsys.(io.Closer); ok {
			if err := c.Close(); err != nil {
				t.Errorf("close %s: %v", label, err)
			}
		}
	}

	schemes := make([]string, len(urls))
	for i, raw := range urls {
		schemes[i], _, _ = strings.Cut(raw, ":")
	}
	for j, name := range files {
		want := sums[0][j]
		t.Logf("%q", name)
		for i, got := range sums {
			s := got[j]
			mbps := 0.0
			if s.elapsed > 0 {
				mbps = float64(s.size) / s.elapsed.Seconds() / 1e6
			}
			t.Logf("    %-6s %13d bytes  %s  %v (%.0f MB/s)", schemes[i], s.size, s.sum,
				s.elapsed.Round(time.Millisecond), mbps)
			if s.sum == "" || s.sum != want.sum || s.size != want.size {
				t.Errorf("%q: %s gives %d bytes %s, %s gives %d bytes %s", name,
					schemes[i], s.size, s.sum, schemes[0], want.size, want.sum)
			}
		}
	}
}

// liveOptions returns the options for u's kind: the ssh-agent for SFTP and
// the SMB_LIVE_* credentials for SMB. fs.Open refuses options of another
// kind, so each URL gets only its own.
func liveOptions(u *url.URL) []fs.OpenOption {
	switch u.Scheme {
	case "sftp":
		return []fs.OpenOption{sftp.WithAgent()}
	case "smb":
		user := os.Getenv("SMB_LIVE_USER")
		if user == "" && u.User != nil {
			user = u.User.Username()
		}
		creds := fs.Credentials{Username: user, Password: os.Getenv("SMB_LIVE_PASSWORD")}
		if domain, name, ok := strings.Cut(user, ";"); ok {
			creds.Domain, creds.Username = domain, name
		}
		if user == "" {
			// A guest session is unsigned, which smb refuses unless told.
			return []fs.OpenOption{smb.WithAllowUnsigned()}
		}
		return []fs.OpenOption{fs.WithCredentials(fs.StaticCredentials(creds))}
	}
	return nil
}

// liveRead reads name in full and returns its size and SHA-256.
func liveRead(ctx context.Context, fsys fs.FS, name string) (liveSum, error) {
	start := time.Now()
	f, err := fsys.OpenContext(ctx, name)
	if err != nil {
		return liveSum{}, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, fs.NewReader(ctx, f))
	if err != nil && !errors.Is(err, io.EOF) {
		return liveSum{size: n}, err
	}
	return liveSum{sum: hex.EncodeToString(h.Sum(nil)), size: n, elapsed: time.Since(start)}, nil
}
