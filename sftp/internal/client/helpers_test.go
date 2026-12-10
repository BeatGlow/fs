package client

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// content returns n deterministic pseudo-random bytes.
func content(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, seed)) //nolint:gosec // deterministic test data
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32()) //nolint:gosec // truncation intended
	}
	return b
}

func testFS() fstest.MapFS {
	mt := time.Unix(1_700_000_000, 0)
	return fstest.MapFS{
		"hello.txt":       {Data: []byte("hello, world\n"), Mode: 0o644, ModTime: mt},
		"empty":           {Data: nil, Mode: 0o600, ModTime: mt},
		"big.bin":         {Data: content(1, 10_000), Mode: 0o644, ModTime: mt},
		"music":           {Mode: fs.ModeDir | 0o755, ModTime: mt},
		"music/a.flac":    {Data: []byte("aaaa"), Mode: 0o644, ModTime: mt},
		"music/b.flac":    {Data: []byte("bb"), Mode: 0o644, ModTime: mt},
		"link":            {Data: []byte("hello.txt"), Mode: fs.ModeSymlink | 0o777, ModTime: mt},
		"dirlink":         {Data: []byte("music"), Mode: fs.ModeSymlink | 0o777, ModTime: mt},
		"music/sub":       {Mode: fs.ModeDir | 0o755, ModTime: mt},
		"music/sub/c.mp3": {Data: []byte("c"), Mode: 0o644, ModTime: mt},
	}
}

type pipeSetup struct {
	c *Client
	b *sftptest.Backend
}

// start serves root over a net.Pipe and returns a client that has not run
// Init.
func start(t testing.TB, root fs.FS, so *sftptest.Options, cfg Config) pipeSetup {
	t.Helper()
	cc, sc := net.Pipe()
	b := sftptest.NewBackend(root, so)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = b.Serve(sc)
	}()
	c := New(cc, cfg)
	t.Cleanup(func() {
		_ = c.Close()
		<-served
	})
	return pipeSetup{c: c, b: b}
}

// startInit is start followed by Init.
func startInit(t testing.TB, root fs.FS, so *sftptest.Options, cfg Config) (pipeSetup, *Info) {
	t.Helper()
	p := start(t, root, so, cfg)
	info, err := p.c.Init(context.Background())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	return p, info
}

// rawServer runs a hand-written server on one end of a net.Pipe. After the
// INIT/VERSION exchange (announcing limits when withLimits is set) it calls
// handle for every request, which answers through send. It returns the client
// end.
func rawServer(t testing.TB, handle func(req wire.Message, send func(wire.Message))) net.Conn {
	t.Helper()
	cc, sc := net.Pipe()
	var wmu sync.Mutex
	send := func(m wire.Message) {
		b, err := wire.Marshal(nil, m, 1<<24)
		if err != nil {
			panic(err)
		}
		wmu.Lock()
		defer wmu.Unlock()
		_, _ = sc.Write(b)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = sc.Close() }()
		typ, payload, err := wire.ReadFrame(sc, 1<<20)
		if err != nil || typ != wire.TypeInit {
			return
		}
		_ = payload
		send(&wire.VersionReply{Version: 3})
		for {
			typ, payload, err := wire.ReadFrame(sc, 1<<20)
			if err != nil {
				return
			}
			m, err := wire.Unmarshal(typ, payload, wire.Limits{MaxPacket: 1 << 20})
			if err != nil {
				return
			}
			handle(m, send)
		}
	}()
	t.Cleanup(func() { _ = cc.Close(); <-done })
	return cc
}

// openHandlesAfterReplies waits until every request c sent, detached ones
// included, has its reply, then returns the server's open handle count. A
// listing closes its handle without waiting, so the count is only settled
// once the CLOSE reply is in.
func openHandlesAfterReplies(t testing.TB, c *Client, b *sftptest.Backend) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(c.slot) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d requests still in flight", len(c.slot))
		}
		time.Sleep(time.Millisecond)
	}
	return b.Stats().OpenHandles
}

func ctx5() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

// recorder is an slog handler that keeps messages.
type recorder struct {
	mu   sync.Mutex
	msgs []string
}

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *recorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	r.msgs = append(r.msgs, rec.Message)
	r.mu.Unlock()
	return nil
}
func (r *recorder) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *recorder) WithGroup(string) slog.Handler      { return r }
func (r *recorder) has(msg string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.msgs {
		if m == msg {
			return true
		}
	}
	return false
}

func newRecorder() (*recorder, logx.Logger) {
	r := &recorder{}
	return r, logx.New(slog.New(r))
}

func mustEqual(t testing.TB, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		n := min(len(got), len(want))
		i := 0
		for i < n && got[i] == want[i] {
			i++
		}
		t.Fatalf("data differs: len got %d want %d, first difference at %d", len(got), len(want), i)
	}
}

var _ = io.EOF

func pipePair() (net.Conn, net.Conn) { return net.Pipe() }

// rawServerExt is rawServer that announces limits@openssh.com.
func rawServerExt(t testing.TB, handle func(req wire.Message, send func(wire.Message))) net.Conn {
	t.Helper()
	cc, sc := net.Pipe()
	var wmu sync.Mutex
	send := func(m wire.Message) {
		b, err := wire.Marshal(nil, m, 1<<24)
		if err != nil {
			panic(err)
		}
		wmu.Lock()
		defer wmu.Unlock()
		_, _ = sc.Write(b)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = sc.Close() }()
		if _, _, err := wire.ReadFrame(sc, 1<<20); err != nil {
			return
		}
		send(&wire.VersionReply{Version: 3, Extensions: []wire.Extension{{Name: wire.ExtLimits, Data: "1"}}})
		for {
			typ, payload, err := wire.ReadFrame(sc, 1<<20)
			if err != nil {
				return
			}
			m, err := wire.Unmarshal(typ, payload, wire.Limits{MaxPacket: 1 << 20})
			if err != nil {
				return
			}
			handle(m, send)
		}
	}()
	t.Cleanup(func() { _ = cc.Close(); <-done })
	return cc
}
