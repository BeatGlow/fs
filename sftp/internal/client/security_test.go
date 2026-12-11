package client

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/defaults"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// writeProbe wraps a connection and reports when a Write starts and returns.
type writeProbe struct {
	net.Conn
	started  chan struct{}
	returned chan struct{}
}

func newWriteProbe(c net.Conn) *writeProbe {
	return &writeProbe{Conn: c, started: make(chan struct{}, 8), returned: make(chan struct{}, 8)}
}

func (p *writeProbe) Write(b []byte) (int, error) {
	p.started <- struct{}{}
	n, err := p.Conn.Write(b)
	p.returned <- struct{}{}
	return n, err
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// A server that never reads must not hold a caller forever: once the ctx has
// ended and the grace period passed, the write is abandoned, the client dies
// and the blocked Write returns.
func TestWriteStalledPeerHonoursCtx(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cc, sc := net.Pipe()
		probe := newWriteProbe(cc)
		c := New(probe, Config{})
		defer func() { _ = sc.Close(); _ = c.Close() }()

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		errc := make(chan error, 1)
		go func() { _, err := c.Init(ctx); errc <- err }()

		// Within the grace period the write is left alone.
		time.Sleep(50*time.Millisecond + writeStallGrace/2)
		synctest.Wait()
		select {
		case <-c.Done():
			t.Fatal("client died inside the grace period")
		default:
		}

		time.Sleep(writeStallGrace)
		synctest.Wait()
		select {
		case err := <-errc:
			if err == nil || !strings.Contains(err.Error(), "write stalled") {
				t.Fatalf("Init error = %v, want write stalled", err)
			}
		default:
			t.Fatal("Init still blocked in Write after ctx and grace")
		}
		select {
		case <-probe.returned:
		default:
			t.Fatal("the blocked Write did not return")
		}
		select {
		case <-c.Done():
		default:
			t.Fatal("client still alive after a stalled write")
		}
		// Other callers fail fast instead of queueing behind the dead write.
		if _, err := c.Stat(t.Context(), "/x"); err == nil {
			t.Fatal("Stat on a dead client succeeded")
		}
	})
}

// A premature reply to a detached request that is still waiting for the
// write lock frees its slot; the failed send must not free it again.
func TestDetachedSlotFreedOnce(t *testing.T) {
	t.Parallel()
	cc, sc := net.Pipe()
	probe := newWriteProbe(cc)
	c := New(probe, Config{MaxInFlight: 4})
	statDone := make(chan struct{})
	t.Cleanup(func() { _ = sc.Close(); _ = c.Close(); <-statDone })

	// Request 1 blocks in Write: the server does not read.
	go func() { defer close(statDone); _, _ = c.Stat(context.Background(), "/a") }()
	<-probe.started

	// Detached CLOSE (id 2) registers, then waits for the write lock.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- c.sendDetached(ctx, &wire.Close{Handle: "h"}) }()
	waitFor(t, "request 2 pending", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.pending[2] != nil
	})

	// The server answers 2 before it was written; deliver frees its slot.
	f, err := wire.Marshal(nil, &wire.StatusReply{Header: wire.Header{ID: 2}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Write(f); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "slot of request 2 freed", func() bool { return len(c.slot) == 1 })

	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("sendDetached = %v, want context.Canceled", err)
	}
	if got := len(c.slot); got != 1 {
		t.Fatalf("slots held = %d with request 1 in flight, want 1", got)
	}
}

// pagedDir returns an initialized client whose server answers OPENDIR, then
// each READDIR from pages in turn (the last page repeats when repeatLast is
// set, otherwise EOF follows), and everything else with STATUS OK.
func pagedDir(t *testing.T, cfg Config, pages [][]wire.NameEntry, repeatLast bool) (*Client, context.Context) {
	t.Helper()
	var n atomic.Int32
	conn := rawServer(t, func(req wire.Message, send func(wire.Message)) {
		hdr := wire.Header{ID: req.(wire.IDer).RequestID()}
		switch req.Type() {
		case wire.TypeOpenDir:
			send(&wire.HandleReply{Header: hdr, Handle: "d"})
		case wire.TypeReadDir:
			i := int(n.Add(1)) - 1
			switch {
			case i < len(pages):
				send(&wire.NameReply{Header: hdr, Entries: pages[i]})
			case repeatLast:
				send(&wire.NameReply{Header: hdr, Entries: pages[len(pages)-1]})
			default:
				send(&wire.StatusReply{Header: hdr, Code: wire.StatusEOF})
			}
		default:
			send(&wire.StatusReply{Header: hdr, Code: wire.StatusOK})
		}
	})
	c := New(conn, cfg)
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := ctx5()
	t.Cleanup(cancel)
	if _, err := c.Init(ctx); err != nil {
		t.Fatal(err)
	}
	return c, ctx
}

func TestDefaultDirLimits(t *testing.T) {
	t.Parallel()
	cfg := Config{}.resolved()
	if cfg.MaxDirEntries != defaults.MaxEntries {
		t.Errorf("MaxDirEntries = %d, want defaults.MaxEntries %d", cfg.MaxDirEntries, defaults.MaxEntries)
	}
	if cfg.MaxDirBytes != DefaultMaxDirBytes || DefaultMaxDirBytes != 32<<20 {
		t.Errorf("MaxDirBytes = %d, want 32 MiB", cfg.MaxDirBytes)
	}
}

func TestReadDirLimits(t *testing.T) {
	t.Parallel()
	names := func(prefix string, n, size int) []wire.NameEntry {
		out := make([]wire.NameEntry, n)
		for i := range out {
			out[i] = wire.NameEntry{Filename: prefix + strings.Repeat("x", size) + string(rune('a'+i%26)) + string(rune('a'+i/26))}
		}
		return out
	}
	tests := []struct {
		name       string
		cfg        Config
		pages      [][]wire.NameEntry
		repeatLast bool
		wantErr    error
	}{
		{"entry cap", Config{MaxDirEntries: 3}, [][]wire.NameEntry{names("a", 2, 1), names("b", 2, 1)}, false, ErrTooManyEntries},
		{"entries at cap", Config{MaxDirEntries: 4}, [][]wire.NameEntry{names("a", 2, 1), names("b", 2, 1)}, false, nil},
		{"byte cap with long names", Config{MaxDirBytes: 2000}, [][]wire.NameEntry{names("a", 3, 800)}, false, ErrTooManyEntries},
		{"byte cap across pages", Config{MaxDirBytes: 1500}, [][]wire.NameEntry{names("a", 1, 800), names("b", 1, 800)}, false, ErrTooManyEntries},
		{"dot pages are no progress", Config{}, [][]wire.NameEntry{{{Filename: "."}, {Filename: ".."}}}, true, ErrNoProgress},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, ctx := pagedDir(t, tc.cfg, tc.pages, tc.repeatLast)
			_, err := c.ReadDir(ctx, "/d")
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("ReadDir error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestReadDirDropsExtendedAttrs(t *testing.T) {
	t.Parallel()
	attrs := wire.Attrs{
		Flags:    wire.AttrPermissions | wire.AttrExtended,
		Perm:     0o644,
		Extended: []wire.Extension{{Name: "x@y", Data: strings.Repeat("z", 1000)}},
	}
	c, ctx := pagedDir(t, Config{}, [][]wire.NameEntry{{{Filename: "f", Longname: "l", Attrs: attrs}}}, false)
	ents, err := c.ReadDir(ctx, "/d")
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name != "f" || ents[0].Attrs.Perm != 0o644 {
		t.Fatalf("entries = %+v", ents)
	}
	if len(ents[0].Attrs.Extended) != 0 {
		t.Fatalf("Extended retained: %+v", ents[0].Attrs.Extended)
	}
}

// FuzzReadLoop feeds an arbitrary byte stream as the server's output while
// requests are in flight. It must not panic or hang, and once every request
// has returned no in-flight slot may stay held.
func FuzzReadLoop(f *testing.F) {
	seed, err := wire.Marshal(nil, &wire.StatusReply{Header: wire.Header{ID: 1}, Code: wire.StatusEOF}, 0)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add(append(append([]byte{}, seed...), seed...))
	f.Add([]byte{0, 0, 0, 5, 101, 0, 0, 0, 9})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, stream []byte) {
		cc, sc := net.Pipe()
		c := New(cc, Config{MaxInFlight: 2})
		go func() {
			// Drain requests, then play the stream and hang up.
			go func() { _, _ = io.Copy(io.Discard, sc) }()
			_, _ = sc.Write(stream)
			_ = sc.Close()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = c.Stat(ctx, "/x")
			}()
		}
		wg.Wait()
		_ = c.Close()
		if n := len(c.slot); n != 0 {
			t.Fatalf("%d slots still held", n)
		}
	})
}

// cancelOnWrite cancels a ctx from inside Write, then reports success.
type cancelOnWrite struct {
	net.Conn
	cancel *atomic.Pointer[context.CancelFunc]
}

func (w cancelOnWrite) Write(b []byte) (int, error) {
	(*w.cancel.Load())()
	return len(b), nil
}

// A write that succeeds must not kill the client later, whether its ctx was
// already done before the write or ended during it.
func TestWriteSuccessNeverKillsClient(t *testing.T) {
	t.Parallel()
	t.Run("ctx done before the write", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			cc, sc := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, sc) }()
			c := New(cc, Config{})
			defer func() { _ = c.Close(); _ = sc.Close() }()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			for range 2000 {
				if err := c.write(ctx, []byte{0, 0, 0, 1, 1}); err == nil {
					t.Fatal("write went out under a done ctx")
				}
			}
			time.Sleep(2 * writeStallGrace)
			synctest.Wait()
			select {
			case <-c.Done():
				t.Fatalf("client killed: %v", c.Err())
			default:
			}
		})
	})
	t.Run("ctx ends during the write", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			cc, sc := net.Pipe()
			defer func() { _ = sc.Close() }()
			var cur atomic.Pointer[context.CancelFunc]
			c := New(cancelOnWrite{Conn: cc, cancel: &cur}, Config{})
			defer func() { _ = c.Close() }()
			for range 200 {
				ctx, cancel := context.WithCancel(t.Context())
				cur.Store(&cancel)
				if err := c.write(ctx, []byte{0, 0, 0, 1, 1}); err != nil {
					t.Fatalf("write: %v", err)
				}
			}
			time.Sleep(2 * writeStallGrace)
			synctest.Wait()
			select {
			case <-c.Done():
				t.Fatalf("client killed: %v", c.Err())
			default:
			}
		})
	})
}

// A server that advertises a tiny read limit must not make reads crawl: values
// under minServerRead are ignored, larger ones still lower the cap.
func TestInitIgnoresTinyServerReadLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		limits wire.ServerLimits
		want   int
	}{
		{"max read 1", wire.ServerLimits{MaxRead: 1}, wire.DefaultMaxRead},
		{"max packet tiny", wire.ServerLimits{MaxPacket: 20}, wire.DefaultMaxRead},
		{"max read just below floor", wire.ServerLimits{MaxRead: minServerRead - 1}, wire.DefaultMaxRead},
		{"max read at floor", wire.ServerLimits{MaxRead: minServerRead}, minServerRead},
		{"max read 8k", wire.ServerLimits{MaxRead: 8192}, 8192},
		{"max packet at floor", wire.ServerLimits{MaxPacket: minServerRead + dataOverhead}, minServerRead},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			conn := rawServerExt(t, func(req wire.Message, send func(wire.Message)) {
				hdr := wire.Header{ID: req.(wire.IDer).RequestID()}
				send(&wire.ExtendedReply{Header: hdr, Data: tc.limits.AppendTo(nil)})
			})
			c := New(conn, Config{})
			t.Cleanup(func() { _ = c.Close() })
			ctx, cancel := ctx5()
			defer cancel()
			info, err := c.Init(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if info.MaxRead != tc.want || c.MaxRead() != tc.want {
				t.Fatalf("MaxRead = %d (client %d), want %d", info.MaxRead, c.MaxRead(), tc.want)
			}
		})
	}
}
