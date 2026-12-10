package fs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const (
	fpA = "SHA256:lbmsoA0yIEcEiVDRnMWuzm+nV+3ZEEpVIURqFoeSspg"
	fpB = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
)

func askFunc(ok bool, calls *[]TrustRequest) TrustProvider {
	var mu sync.Mutex
	return TrustFunc(func(_ context.Context, req TrustRequest) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if calls != nil {
			*calls = append(*calls, req)
		}
		return ok, nil
	})
}

func req(t *testing.T, rawURL, fp string) TrustRequest {
	t.Helper()
	return TrustRequest{URL: mustParse(t, rawURL), Type: "x509", Fingerprint: fp, Reason: "unknown authority"}
}

func TestPinStoreAcceptAppendsAndRemembers(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "sub", "pins")
	var asked []TrustRequest
	s := NewPinStore(path, askFunc(true, &asked))
	ctx := context.Background()

	ok, err := s.Trust(ctx, req(t, "https://NAS.local:8443/x", fpA))
	if err != nil || !ok {
		t.Fatalf("Trust = %v, %v", ok, err)
	}
	if len(asked) != 1 || asked[0].Changed {
		t.Fatalf("ask calls = %+v, want one, unchanged", asked)
	}
	// Known now: no second prompt, even through a store without ask.
	for _, st := range []ManagedTrustProvider{s, NewPinStore(path, nil)} {
		if ok, err := st.Trust(ctx, req(t, "https://nas.local:8443/y", fpA)); err != nil || !ok {
			t.Errorf("known pin: Trust = %v, %v", ok, err)
		}
	}
	if len(asked) != 1 {
		t.Errorf("ask called %d times, want 1", len(asked))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "nas.local:8443 " + fpA + " x509\n"; string(b) != want {
		t.Errorf("file = %q, want %q", b, want)
	}
	entries, err := s.TrustEntries(ctx)
	if err != nil || len(entries) != 1 || entries[0].Host != "nas.local:8443" || entries[0].Fingerprint != fpA || entries[0].Type != "x509" {
		t.Errorf("TrustEntries = %+v, %v", entries, err)
	}
	// Another host with the same fingerprint is not trusted.
	if ok, _ := NewPinStore(path, nil).Trust(ctx, req(t, "https://other/", fpA)); ok {
		t.Error("pin for one host trusted another")
	}
}

func TestPinStoreDeclineAndErrors(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "pins")
	ctx := context.Background()
	boom := errors.New("boom")
	tests := []struct {
		name    string
		store   ManagedTrustProvider
		req     TrustRequest
		want    bool
		wantErr error
	}{
		{"nil ask", NewPinStore(path, nil), req(t, "https://h/", fpA), false, nil},
		{"ask declines", NewPinStore(path, askFunc(false, nil)), req(t, "https://h/", fpA), false, nil},
		{"ask fails", NewPinStore(path, TrustFunc(func(context.Context, TrustRequest) (bool, error) { return true, boom })), req(t, "https://h/", fpA), false, boom},
		{"no host", NewPinStore(path, askFunc(true, nil)), TrustRequest{Fingerprint: fpA}, false, ErrInvalid},
		{"no fingerprint", NewPinStore(path, askFunc(true, nil)), req(t, "https://h/", ""), false, ErrInvalid},
	}
	for _, tt := range tests {
		got, err := tt.store.Trust(ctx, tt.req)
		if got != tt.want || !errors.Is(err, tt.wantErr) {
			t.Errorf("%s: Trust = %v, %v, want %v, %v", tt.name, got, err, tt.want, tt.wantErr)
		}
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a declined request created the file: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := NewPinStore(path, nil).Trust(cctx, req(t, "https://h/", fpA)); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled Trust error = %v", err)
	}
}

func TestPinStoreChanged(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "pins")
	if err := os.WriteFile(path, []byte("nas "+fpA+" x509\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var asked []TrustRequest
	s := NewPinStore(path, askFunc(false, &asked))
	ctx := context.Background()

	if ok, err := s.Trust(ctx, req(t, "https://nas/", fpB)); ok || err != nil {
		t.Fatalf("Trust(different pin) = %v, %v", ok, err)
	}
	if ok, err := s.Trust(ctx, req(t, "https://unknown-host/", fpB)); ok || err != nil {
		t.Fatalf("Trust(unknown host) = %v, %v", ok, err)
	}
	if len(asked) != 2 || !asked[0].Changed || asked[1].Changed {
		t.Errorf("Changed flags = %v, %v, want true, false", asked[0].Changed, asked[1].Changed)
	}

	// Accepting a changed pin appends; the old pin stays until removed.
	s = NewPinStore(path, askFunc(true, nil))
	if ok, err := s.Trust(ctx, req(t, "https://nas/", fpB)); !ok || err != nil {
		t.Fatalf("accept changed = %v, %v", ok, err)
	}
	entries, _ := s.TrustEntries(ctx)
	if len(entries) != 2 {
		t.Errorf("entries = %+v, want both pins", entries)
	}
}

func TestPinStoreFilePermissions(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := filepath.Join(t.TempDir(), "cfg", "fs")
	path := filepath.Join(dir, "pins")
	s := NewPinStore(path, askFunc(true, nil))
	if _, err := s.Trust(context.Background(), req(t, "https://h/", fpA)); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{path: 0o600, dir: 0o700} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", p, got, want)
		}
	}
	// Removal keeps the mode.
	entries, _ := s.TrustEntries(context.Background())
	if err := s.RemoveTrust(context.Background(), entries[0].ID); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("after removal: %v, %v", st, err)
	}
}

func TestPinStoreSeesExternalEdits(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "pins")
	s := NewPinStore(path, nil)
	ctx := context.Background()
	r := req(t, "https://h/", fpA)
	if ok, _ := s.Trust(ctx, r); ok {
		t.Fatal("trusted before the file exists")
	}
	if err := os.WriteFile(path, []byte("h "+fpA+" x509\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Trust(ctx, r); !ok || err != nil {
		t.Errorf("pin added by another process not seen: %v, %v", ok, err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Trust(ctx, r); ok {
		t.Error("pin removed by another process still trusted")
	}
	if entries, err := s.TrustEntries(ctx); err != nil || len(entries) != 0 {
		t.Errorf("TrustEntries = %v, %v", entries, err)
	}
}

func TestPinStoreRemove(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "pins")
	content := "# my pins\n\nh1 " + fpA + " x509\nbroken line\n# h2 " + fpB + " x509\nh2 " + fpB + " x509\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewPinStore(path, nil)
	ctx := context.Background()
	entries, err := s.TrustEntries(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("TrustEntries = %+v, %v, want 2 (comments and junk skipped)", entries, err)
	}
	if err := s.RemoveTrust(ctx, entries[0].ID); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	want := "# my pins\n\nbroken line\n# h2 " + fpB + " x509\nh2 " + fpB + " x509\n"
	if string(b) != want {
		t.Errorf("file after removal = %q, want %q", b, want)
	}
	if err := s.RemoveTrust(ctx, entries[0].ID); !errors.Is(err, ErrNotExist) {
		t.Errorf("second RemoveTrust error = %v, want ErrNotExist", err)
	}
	if err := s.RemoveTrust(ctx, "nope"); !errors.Is(err, ErrNotExist) {
		t.Errorf("unknown ID error = %v, want ErrNotExist", err)
	}
	// The removed host asks again.
	var asked []TrustRequest
	if ok, _ := NewPinStore(path, askFunc(false, &asked)).Trust(ctx, req(t, "https://h1/", fpA)); ok || len(asked) != 1 {
		t.Errorf("after removal: trusted=%v asked=%d", ok, len(asked))
	}
	// No temporary files are left behind.
	files, _ := os.ReadDir(filepath.Dir(path))
	if len(files) != 1 {
		t.Errorf("directory has %d files, want only the store", len(files))
	}
}

// TestPinStoreRemoveIsAtomic checks that readers racing with removals see
// either the old or the new file, never a partial one.
func TestPinStoreRemoveIsAtomic(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "pins")
	var sb strings.Builder
	const n = 200
	for i := range n {
		fmt.Fprintf(&sb, "host%d %s x509\n", i, fpA)
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := NewPinStore(path, nil)
	entries, _ := s.TrustEntries(ctx)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // an independent reader, like another process
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("read: %v", err)
				return
			}
			if len(b) > 0 && b[len(b)-1] != '\n' || strings.Count(string(b), "\n") > n {
				t.Errorf("partial file: %d bytes", len(b))
				return
			}
		}
	}()
	for _, e := range entries[:100] {
		if err := s.RemoveTrust(ctx, e.ID); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if left, _ := s.TrustEntries(ctx); len(left) != n-100 {
		t.Errorf("%d entries left, want %d", len(left), n-100)
	}
}

func TestPinStoreConcurrent(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "pins")
	ctx := context.Background()
	s := NewPinStore(path, askFunc(true, nil))
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			host := fmt.Sprintf("https://host%d/", i%4) // four writers per host
			for range 20 {
				if ok, err := s.Trust(ctx, req(t, host, fpA)); err != nil || !ok {
					t.Errorf("Trust = %v, %v", ok, err)
					return
				}
				if _, err := s.TrustEntries(ctx); err != nil {
					t.Errorf("TrustEntries: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	entries, err := s.TrustEntries(ctx)
	if err != nil || len(entries) != 4 {
		t.Errorf("entries = %d (%v), want 4: one pin per host", len(entries), err)
	}
}

func TestPinStoreAppendAfterMissingNewline(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "pins")
	if err := os.WriteFile(path, []byte("a "+fpA+" x509"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewPinStore(path, askFunc(true, nil))
	if _, err := s.Trust(context.Background(), req(t, "https://b/", fpB)); err != nil {
		t.Fatal(err)
	}
	entries, _ := s.TrustEntries(context.Background())
	if len(entries) != 2 {
		t.Errorf("entries = %+v, want both lines parsed", entries)
	}
}
