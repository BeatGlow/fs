package smb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"math/rand/v2"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// dialOpts starts a fake server for tree and dials it with query and opts.
func dialOpts(t *testing.T, sopts smbtest.Options, tree gofs.FS, query string, opts ...fs.OpenOption) (*FS, *smbtest.Server) {
	t.Helper()
	sopts.Shares = map[string]gofs.FS{"share": tree}
	if sopts.Credits == 0 {
		sopts.Credits = 64
	}
	srv, err := smbtest.NewServer(sopts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/share"+query, append(opts, WithAllowUnsigned())...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv
}

// randomData returns n reproducible bytes.
func randomData(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{1, 2}).Read(b)
	return b
}

func countCommand(srv *smbtest.Server, cmd uint16) int {
	n := 0
	for _, r := range srv.Requests() {
		if r.Command == cmd {
			n++
		}
	}
	return n
}

func TestConcurrentReadAt(t *testing.T) {
	t.Parallel()
	data := randomData(3<<20 + 777)
	f, _ := dialOpts(t, smbtest.Options{}, fstest.MapFS{"song.flac": {Data: data}}, "?rsize=65536&maxinflight=8")
	file, err := f.OpenContext(t.Context(), "song.flac")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	r := file.(*File)
	var wg sync.WaitGroup
	for g := range 100 {
		wg.Go(func() {
			rng := rand.New(rand.NewChaCha8(sha256.Sum256(fmt.Appendf(nil, "reader %d", g)))) //nolint:gosec // reproducible test offsets
			for range 3 {
				off := rng.IntN(len(data))
				p := make([]byte, rng.IntN(400<<10)+1)
				n, err := r.ReadAt(p, int64(off))
				want := min(len(p), len(data)-off)
				if n != want || (n < len(p)) != errors.Is(err, io.EOF) || (err != nil && !errors.Is(err, io.EOF)) {
					t.Errorf("ReadAt(%d bytes at %d) = %d, %v; want %d", len(p), off, n, err, want)
					return
				}
				if !bytes.Equal(p[:n], data[off:off+n]) {
					t.Errorf("ReadAt(%d bytes at %d): data differs", len(p), off)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestReadAhead(t *testing.T) {
	t.Parallel()
	data := randomData(1<<20 + 100)
	tree := fstest.MapFS{"a.flac": {Data: data}}
	tests := []struct {
		name  string
		query string
		reads int // READ requests for the whole file in 4 KiB Reads
		pref  int
	}{
		{"read-ahead", "?rsize=65536&readahead=262144", 17, 256 << 10},
		{"off", "?rsize=65536&readahead=-1", (len(data) + 4095) / 4096, 64 << 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, srv := dialOpts(t, smbtest.Options{}, tree, tt.query)
			file, err := f.OpenContext(t.Context(), "a.flac")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			if p := file.(*File).PreferredReadSize(); p != tt.pref {
				t.Errorf("PreferredReadSize = %d, want %d", p, tt.pref)
			}
			before := countCommand(srv, smbtest.CommandRead)
			var got bytes.Buffer
			buf := make([]byte, 4096)
			for {
				n, err := file.Read(buf)
				got.Write(buf[:n])
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(got.Bytes(), data) {
				t.Fatal("data differs")
			}
			// The final READ at the end of the file is counted too.
			if n := countCommand(srv, smbtest.CommandRead) - before; n < tt.reads || n > tt.reads+1 {
				t.Errorf("%d READ requests, want %d", n, tt.reads)
			}
		})
	}
}

func TestMaxOpenFiles(t *testing.T) {
	t.Parallel()
	tree := fstest.MapFS{"a": {Data: []byte("a")}, "b": {Data: []byte("b")}}
	f, _ := dialOpts(t, smbtest.Options{}, tree, "", WithConnLimits(0, 2))
	a, err := f.Open("a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Open("b")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := f.OpenContext(ctx, "a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("third Open = %v, want DeadlineExceeded", err)
	}
	// ReadFile needs a slot too; it gets one when a file is closed.
	done := make(chan error, 1)
	go func() {
		_, err := f.ReadFile("b")
		done <- err
	}()
	_ = a.Close()
	if err := <-done; err != nil {
		t.Errorf("ReadFile after Close: %v", err)
	}
	if _, err := f.Open("missing"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("Open(missing) = %v", err)
	}
	// The failed Open gave its slot back.
	c, err := f.Open("a")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_ = b.Close()
}

// TestPendingRead runs in a synctest bubble: the 200ms CallTimeout and the
// pending delays are exact, and a loaded machine can't change the outcome.
func TestPendingRead(t *testing.T) {
	t.Parallel()
	tree := fstest.MapFS{"a": {Data: []byte("hello")}}
	pendReads := func(d time.Duration) func(smbtest.Request) time.Duration {
		return func(r smbtest.Request) time.Duration {
			if r.Command == smbtest.CommandRead {
				return d
			}
			return 0
		}
	}
	tests := []struct {
		name    string
		pend    time.Duration
		stop    time.Duration // caller deadline, 0 for none
		wantErr error
	}{
		// After the interim answer the read may take eight times the
		// 200ms CallTimeout.
		{name: "pending beyond CallTimeout", pend: 300 * time.Millisecond},
		{name: "never answered", pend: -1, wantErr: context.DeadlineExceeded},
		{name: "caller gives up", pend: -1, stop: 150 * time.Millisecond, wantErr: context.DeadlineExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f, srv := dialPipe(t, smbtest.Options{Pend: pendReads(tt.pend)}, tree, "?timeout=200ms&readahead=-1")
				file, err := f.OpenContext(t.Context(), "a")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = file.Close() }()
				ctx := t.Context()
				if tt.stop > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tt.stop)
					defer cancel()
				}
				buf := make([]byte, 16)
				n, err := file.(*File).ReadContext(ctx, buf)
				if !errors.Is(err, tt.wantErr) || (err == nil && string(buf[:n]) != "hello") {
					t.Fatalf("Read = %d %q, %v; want %v", n, buf[:n], err, tt.wantErr)
				}
				if tt.wantErr == nil {
					return
				}
				// The client cancelled the read by its AsyncId, and the
				// connection still works.
				synctest.Wait() // the server has handled the CANCEL
				for _, r := range srv.Requests() {
					if r.Command == smbtest.CommandCancel && r.AsyncID == 0 {
						t.Errorf("CANCEL without AsyncId: %+v", r)
					}
				}
				if countCommand(srv, smbtest.CommandCancel) != 1 {
					t.Errorf("%d CANCEL requests, want 1", countCommand(srv, smbtest.CommandCancel))
				}
				// The single NEGOTIATE below proves it is the same connection.
				if _, err := f.Stat("a"); err != nil {
					t.Fatalf("Stat after cancel: %v", err)
				}
				if n := countCommand(srv, smbtest.CommandNegotiate); n != 1 {
					t.Errorf("%d NEGOTIATE requests, want 1: the cancel cost the connection", n)
				}
			})
		})
	}
}

// TestCloseDoesNotWait runs in a synctest bubble: a Close that waited for
// the server would move the fake clock, so it must take no time at all.
func TestCloseDoesNotWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tree := fstest.MapFS{"a": {Data: []byte("a")}}
		never := func(r smbtest.Request) time.Duration {
			if r.Command == smbtest.CommandClose {
				return -1
			}
			return 0
		}
		f, srv := dialPipe(t, smbtest.Options{Pend: never}, tree, "?timeout=5s", WithConnLimits(0, 1))
		for range 3 {
			file, err := f.Open("a")
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := file.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("Close took %v with the server never answering", d)
			}
		}
		if n := countCommand(srv, smbtest.CommandClose); n < 3 {
			t.Errorf("%d CLOSE requests, want at least 3", n)
		}
		if _, err := f.Stat("a"); err != nil {
			t.Errorf("Stat after detached closes: %v", err)
		}
	})
}
