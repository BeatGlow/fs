//go:build integration

package smb

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// The tests run against the Samba container of test/integration/samba
// (make smb-up, or make integration-smb for every protocol variant) and are
// skipped unless SMB_TEST_ADDR is set:
//
//	SMB_TEST_ADDR          host:port of smbd
//	SMB_TEST_MAX_DIALECT   the container's server max protocol as a dialect
//	                       (2.0.2, 2.1, 3.0, 3.0.2 or 3.1.1); default 3.1.1

func testAddr(t *testing.T) string {
	t.Helper()
	addr := os.Getenv("SMB_TEST_ADDR")
	if addr == "" {
		t.Skip("SMB_TEST_ADDR is not set")
	}
	return addr
}

func maxDialect(t *testing.T) wire.Dialect {
	t.Helper()
	s := os.Getenv("SMB_TEST_MAX_DIALECT")
	if s == "" {
		return wire.Dialect311
	}
	for _, d := range session.AllDialects {
		if d.String() == s {
			return d
		}
	}
	t.Fatalf("SMB_TEST_MAX_DIALECT %q is not a dialect", s)
	return 0
}

// TestIntegrationNegotiate offers all dialects, then each one on its own,
// and checks what Samba selects.
func TestIntegrationNegotiate(t *testing.T) {
	t.Parallel()
	addr, top := testAddr(t), maxDialect(t)
	offers := [][]wire.Dialect{nil}
	for _, d := range session.AllDialects {
		offers = append(offers, []wire.Dialect{d})
	}
	for _, offer := range offers {
		name, want := "all", top
		if offer != nil {
			name, want = offer[0].String(), offer[0]
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			n, err := probe(ctx, addr, "localhost", offer)
			if want > top {
				if err == nil {
					t.Fatalf("server limited to %v accepted %v", top, n.Dialect)
				}
				return
			}
			if err != nil {
				t.Fatalf("probe: %v", err)
			}
			if n.Dialect != want {
				t.Errorf("dialect %v, want %v", n.Dialect, want)
			}
			if want == wire.Dialect311 && (n.Cipher == wire.CipherNone || n.Preauth == ([64]byte{})) {
				t.Errorf("3.1.1 without a cipher or pre-auth hash: cipher %d", n.Cipher)
			}
			if len(n.GSSToken) == 0 {
				t.Error("no SPNEGO token in the NEGOTIATE response")
			}
			t.Logf("%v cipher %s signing %s max read %d", n.Dialect, cipherName(n.Cipher), signingName(n.SigningAlgorithm), n.MaxReadSize)
		})
	}
}
