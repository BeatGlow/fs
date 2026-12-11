package ftp

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestCloseCutsParkedStreamAfterAnotherEnded checks that a File with two
// streams stays registered until both are released, so that closing the FS
// cuts the one still parked.
func TestCloseCutsParkedStreamAfterAnotherEnded(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	fl, ok := file.(*File)
	if !ok {
		t.Fatalf("Open returned %T", file)
	}
	ctx := context.Background()
	s1, err := fl.start(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := fl.start(ctx, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	fl.release(s2) // the other stream ends while s1 is in use
	fl.park(s1)
	f.c.shutdown()
	if open, _ := f.c.pool.Stats(); open != 0 {
		t.Errorf("%d connections still open after FS.Close", open)
	}
}

// TestStartNoRESTRace starts four transfers at once on a server that
// refuses REST, with two connections. The first refusal sets the flag, and
// the transfers still waiting for a connection send REST on the one that
// comes back: the refusal flag of a connection must not be read after the
// connection went back to the pool. Run with -race: the check is for the
// detector, the test does not fail on its own.
func TestStartNoRESTRace(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{
		NoREST: true,
		Fault: func(cmd, _ string) *ftptest.Fault {
			if cmd == "REST" {
				time.Sleep(50 * time.Millisecond) // let every transfer pass the flag check
			}
			return nil
		},
	})
	f := dialTo(t, srv, "/", WithMaxConns(2), WithReads(1<<20, 0), WithActive(true, "127.0.0.1"))
	var files []*File
	for range 4 {
		file, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file.(*File)) //nolint:forcetypeassert // Open returns *File
	}
	var wg sync.WaitGroup
	for i, file := range files {
		wg.Go(func() {
			defer func() { _ = file.Close() }()
			_, _ = file.ReadAt(make([]byte, 10), int64(i+1)*1000)
		})
	}
	wg.Wait()
}

// TestCloseQuitsInParallel checks that FS.Close waits for QUIT on all idle
// connections together: with a server that never answers, it takes one
// quitTimeout and not one per connection.
func TestCloseQuitsInParallel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, dial := memStart(t, testTree(), &ftptest.Options{
			Fault: func(cmd, _ string) *ftptest.Fault {
				if cmd == "QUIT" {
					return &ftptest.Fault{} // no reply
				}
				return nil
			},
		})
		f := memDial(t, srv, dial, "/", WithMaxConns(4))
		var files []*File
		for range 4 {
			file, err := f.Open("big.bin")
			if err != nil {
				t.Fatal(err)
			}
			fl := file.(*File) //nolint:forcetypeassert // Open returns *File
			if _, err := fl.ReadAt(make([]byte, 10), 0); err != nil {
				t.Fatal(err)
			}
			files = append(files, fl)
		}
		for _, fl := range files {
			_ = fl.Close()
		}
		if _, idle := f.c.pool.Stats(); idle < 4 {
			t.Fatalf("%d idle connections, want 4", idle)
		}
		start := time.Now()
		_ = f.Close()
		// In parallel Close takes one quitTimeout (2s); one at a time it
		// took 8s. The bubble's clock is exact, so twice quitTimeout tells
		// them apart.
		if got := time.Since(start); got >= 2*quitTimeout {
			t.Errorf("Close took %v with 4 idle connections, want one quitTimeout (%v)", got, quitTimeout)
		}
	})
}

// TestRestartChecksTheFile: a transfer that restarts after the first one
// asks MLST, and fails with ErrChanged when the size or the time moved.
func TestRestartChecksTheFile(t *testing.T) {
	t.Parallel()
	newer := modTime.Add(time.Hour)
	tests := []struct {
		name    string
		opts    *ftptest.Options
		change  func(m *ftptest.MutFS)
		wantErr bool
	}{
		{name: "size and time", change: func(m *ftptest.MutFS) {
			m.Set("big.bin", &fstest.MapFile{Data: content(9, 3<<20+777), Mode: 0o644, ModTime: newer})
		}, wantErr: true},
		{name: "time only", change: func(m *ftptest.MutFS) {
			m.Set("big.bin", &fstest.MapFile{Data: content(1, 3<<20+12345), Mode: 0o644, ModTime: newer})
		}, wantErr: true},
		{name: "size only", change: func(m *ftptest.MutFS) {
			m.Set("big.bin", &fstest.MapFile{Data: content(9, 3<<20+777), Mode: 0o644, ModTime: modTime})
		}, wantErr: true},
		{name: "untouched", change: func(*ftptest.MutFS) {}},
		{name: "no MLST", opts: &ftptest.Options{NoMLSD: true}, change: func(m *ftptest.MutFS) {
			m.Set("big.bin", &fstest.MapFile{Data: content(9, 3<<20+12345), Mode: 0o644, ModTime: newer})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := ftptest.NewMutFS(testTree())
			srv := start(t, m, tc.opts)
			f := dialTo(t, srv, "/", WithReads(64<<10, -1))
			file, err := f.Open("big.bin")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			ra := file.(io.ReaderAt)
			if _, err := ra.ReadAt(make([]byte, 100), 0); err != nil {
				t.Fatal(err)
			}
			tc.change(m)
			_, err = ra.ReadAt(make([]byte, 100), 2<<20) // a jump: a new transfer
			if got := errors.Is(err, fs.ErrChanged); got != tc.wantErr {
				t.Errorf("ReadAt after the change: error = %v, want ErrChanged = %v", err, tc.wantErr)
			}
		})
	}
}
