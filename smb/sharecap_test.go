package smb

import (
	"errors"
	"fmt"
	gofs "io/fs"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// TestShareCap checks that host mode keeps at most maxShares shares
// connected: idle shares make room for new ones, and shares with open
// files are never disconnected.
func TestShareCap(t *testing.T) {
	t.Parallel()
	const n = maxShares + 6
	shares := make(map[string]gofs.FS, n)
	for i := range n {
		shares[fmt.Sprintf("s%02d", i)] = fstest.MapFS{"f.txt": {Data: []byte("f")}}
	}
	srv, err := smbtest.NewServer(smbtest.Options{Shares: shares, Credits: 64})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	f := dialHost(t, srv, "?maxopen=100")

	// Every share connects in turn; the idle ones are disconnected.
	for i := range n {
		if _, err := f.Stat(fmt.Sprintf("s%02d/f.txt", i)); err != nil {
			t.Fatalf("Stat on share %d: %v", i, err)
		}
	}
	f.c.mu.Lock()
	connected := len(f.c.cur.shares)
	f.c.mu.Unlock()
	if connected != maxShares {
		t.Errorf("%d shares connected, want %d", connected, maxShares)
	}
	// A share used again after eviction connects again.
	if _, err := f.Stat("s00/f.txt"); err != nil {
		t.Errorf("Stat on an evicted share: %v", err)
	}

	// With a file open on maxShares shares, no share can make room.
	var files []gofs.File
	for i := range maxShares {
		file, err := f.Open(fmt.Sprintf("s%02d/f.txt", i))
		if err != nil {
			t.Fatalf("Open on share %d: %v", i, err)
		}
		files = append(files, file)
	}
	if _, err := f.Stat(fmt.Sprintf("s%02d/f.txt", n-1)); !errors.Is(err, errTooManyShares) {
		t.Errorf("Stat with every share busy = %v, want errTooManyShares", err)
	}
	// The open files still read: their shares were kept.
	for i, file := range files {
		if _, err := file.Read(make([]byte, 1)); err != nil {
			t.Errorf("Read on share %d: %v", i, err)
		}
	}
	_ = files[0].Close()
	if _, err := f.Stat(fmt.Sprintf("s%02d/f.txt", n-1)); err != nil {
		t.Errorf("Stat after a Close = %v", err)
	}
	for _, file := range files[1:] {
		_ = file.Close()
	}
	if got := countCommand(srv, smbtest.CommandTreeDisconnect); got < n-maxShares {
		t.Errorf("%d TREE_DISCONNECT, want at least %d", got, n-maxShares)
	}
}
