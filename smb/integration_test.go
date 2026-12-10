//go:build integration

package smb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	pfs "github.com/BeatGlow/fs"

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

// dialPublic opens the guest share of the Samba container.
func dialPublic(t *testing.T) *FS {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	f, err := Dial(ctx, "smb://"+testAddr(t)+"/public")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestIntegrationGuestTestFS(t *testing.T) {
	t.Parallel()
	f := dialPublic(t)
	sub, err := f.Sub("dir")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "a.txt", "b.txt", "sub/deep.txt"); err != nil {
		t.Error(err)
	}
}

func TestIntegrationGuestRead(t *testing.T) {
	t.Parallel()
	f := dialPublic(t)
	ents, err := f.ReadDirContext(t.Context(), ".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	t.Logf("root: %v", names)
	for _, want := range []string{"big.bin", "dir", "empty", "hello.txt", "link", "many", "ünïcödé.txt"} {
		if !slices.Contains(names, want) {
			t.Errorf("root listing lacks %q", want)
		}
	}
	if b, err := f.ReadFile("hello.txt"); err != nil || string(b) != "hello, world\n" {
		t.Errorf("hello.txt = %q, %v", b, err)
	}
	if b, err := f.ReadFile("link"); err != nil || string(b) != "hello, world\n" {
		t.Errorf("link = %q, %v", b, err)
	}
	if b, err := f.ReadFile("ünïcödé.txt"); err != nil || string(b) != "unicode\n" {
		t.Errorf("unicode = %q, %v", b, err)
	}
	want, err := f.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatal(err)
	}
	big, err := f.ReadFile("big.bin")
	sum := sha256.Sum256(big)
	if err != nil || len(big) != 5<<20 || hex.EncodeToString(sum[:]) != strings.TrimSpace(string(want)) {
		t.Errorf("big.bin: %d bytes, %v", len(big), err)
	}
	many, err := f.ReadDir("many")
	if err != nil || len(many) != 1500 {
		t.Errorf("many: %d entries, %v", len(many), err)
	}
	fi, err := f.Stat("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	id, ok := pfs.FileID(fi)
	t.Logf("hello.txt: %v id %q (%v) version %q", fi, id, ok, pfs.Version(fi))
	if _, err := f.Stat("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat(missing) = %v", err)
	}
	if _, err := f.ReadFile("escape"); err == nil {
		t.Error("escape symlink was readable")
	} else {
		t.Logf("escape: %v", err)
	}
}

func TestIntegrationPrivateRefusesAnonymous(t *testing.T) {
	t.Parallel()
	_, err := Dial(t.Context(), "smb://"+testAddr(t)+"/private")
	if !errors.Is(err, ErrAuth) {
		t.Errorf("Dial(private) = %v, want ErrAuth", err)
	}
}
