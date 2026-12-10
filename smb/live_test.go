//go:build live

// Live checks against real SMB servers, run by hand with make live-smb.
// They are not part of make check or make integration and are never run by
// automation. Set SMB_LIVE_URLS to a comma-separated list of smb:// URLs.
// Each delivery of the client adds checks here: D0 connects, D1 negotiates.

package smb

import (
	"context"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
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
				addr, n.Dialect, cipherName(n.Cipher), signingName(n.SigningAlgorithm), n.SigningRequired(),
				n.SupportsEncryption(), n.MaxReadSize, n.MaxWriteSize, n.MaxTransactSize, n.ServerCapabilities, len(n.GSSToken))
		})
	}
}
