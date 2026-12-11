package sftp

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// swapFS lets a test change the tree the server serves.
type swapFS struct{ p atomic.Pointer[fstest.MapFS] }

func newSwapFS(m fstest.MapFS) *swapFS { s := &swapFS{}; s.p.Store(&m); return s }

func (s *swapFS) set(m fstest.MapFS)                        { s.p.Store(&m) }
func (s *swapFS) Open(n string) (gofs.File, error)          { return s.p.Load().Open(n) }
func (s *swapFS) ReadLink(n string) (string, error)         { return s.p.Load().ReadLink(n) }
func (s *swapFS) Lstat(n string) (gofs.FileInfo, error)     { return s.p.Load().Lstat(n) }
func (s *swapFS) ReadDir(n string) ([]gofs.DirEntry, error) { return s.p.Load().ReadDir(n) }
func (s *swapFS) Stat(n string) (gofs.FileInfo, error)      { return s.p.Load().Stat(n) }

func TestReconnectAfterDrop(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatal(err)
	}
	srv.DropConnections()
	// The next call may find the old connection dead or half dead; either
	// way it succeeds on a new one.
	for _, name := range []string{"hello.txt", "music"} {
		if _, err := f.Stat(name); err != nil {
			t.Fatalf("Stat(%q) after drop: %v", name, err)
		}
	}
	if got := srv.Stats().Conns; got != 2 {
		t.Fatalf("Conns = %d, want 2", got)
	}
	if es, err := f.ReadDir("music"); err != nil || len(es) != 3 {
		t.Fatalf("ReadDir after reconnect: %v, %v", es, err)
	}
}

func TestOpenFileSurvivesReconnect(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	want := content(1, 1<<20+12345)
	got := make([]byte, 1000)
	if _, err := file.(io.ReaderAt).ReadAt(got, 5000); err != nil || !bytes.Equal(got, want[5000:6000]) {
		t.Fatalf("first read: %v", err)
	}
	srv.DropConnections()
	if _, err := file.(io.ReaderAt).ReadAt(got, 7000); err != nil || !bytes.Equal(got, want[7000:8000]) {
		t.Fatalf("read after reconnect: %v", err)
	}
	// Sequential reads continue too.
	if _, err := io.ReadFull(file, got); err != nil || !bytes.Equal(got, want[:1000]) {
		t.Fatalf("Read after reconnect: %v", err)
	}
	if got := srv.Stats().Conns; got != 2 {
		t.Fatalf("Conns = %d, want 2", got)
	}
	if err := file.Close(); err != nil { // the stale handle is not sent anywhere
		t.Fatal(err)
	}
}

func TestReconnectInMidRead(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	srv.Faults().Add(sftptest.Fault{Op: wire.TypeRead, Times: 1, Drop: true})
	want := content(1, 1<<20+12345)
	got := make([]byte, 600_000)
	n, err := file.(io.ReaderAt).ReadAt(got, 100)
	if err != nil || n != len(got) || !bytes.Equal(got, want[100:100+len(got)]) {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	if c := srv.Stats().Conns; c != 2 {
		t.Fatalf("Conns = %d, want 2", c)
	}
}

// dropAndWait drops the server's connections and waits until the client has
// noticed, so the next call starts from a known state instead of racing the
// close.
func dropAndWait(t *testing.T, f *FS, srv *sftptest.Server) {
	t.Helper()
	cn := f.c.sess.Current()
	srv.DropConnections()
	if cn == nil {
		return
	}
	select {
	case <-cn.Client.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("client did not notice the dropped connection")
	}
}

func TestFileChangedAcrossReconnect(t *testing.T) {
	t.Parallel()
	tree := fstest.MapFS{"x": {Data: bytes.Repeat([]byte("a"), 5000), Mode: 0o644, ModTime: modTime}}
	sw := newSwapFS(tree)
	srv := start(t, sw, nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("x")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	buf := make([]byte, 10)
	if _, err := file.(io.ReaderAt).ReadAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	sw.set(fstest.MapFS{"x": {Data: bytes.Repeat([]byte("b"), 6000), Mode: 0o644, ModTime: modTime}}) // another size
	dropAndWait(t, f, srv)
	_, err = file.(io.ReaderAt).ReadAt(buf, 0)
	if !errors.Is(err, ErrChanged) || !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("err = %v, want ErrChanged", err)
	}
	// A changed modification time counts as well.
	sw.set(fstest.MapFS{"x": {Data: bytes.Repeat([]byte("a"), 5000), Mode: 0o644, ModTime: modTime.Add(time.Hour)}})
	if _, err = file.(io.ReaderAt).ReadAt(buf, 0); !errors.Is(err, ErrChanged) {
		t.Fatalf("mtime change: err = %v", err)
	}
	// Back to the original: the file opens again.
	sw.set(tree)
	if _, err = file.(io.ReaderAt).ReadAt(buf, 0); err != nil || string(buf) != "aaaaaaaaaa" {
		t.Fatalf("restored file: %q, %v", buf, err)
	}
	// A deleted file is not found.
	dropAndWait(t, f, srv)
	sw.set(fstest.MapFS{})
	if _, err = file.(io.ReaderAt).ReadAt(buf, 0); !errors.Is(err, gofs.ErrNotExist) {
		t.Fatalf("deleted file: err = %v", err)
	}
}

func TestReconnectDisabled(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/", WithTimeouts(0, 0, -1, 0))
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatal(err)
	}
	srv.DropConnections()
	var err error
	for range 50 { // the client notices the drop asynchronously
		if _, err = f.Stat("hello.txt"); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err == nil {
		t.Fatal("Stat kept working after the connection was dropped")
	}
	if got := srv.Stats().Conns; got != 1 {
		t.Fatalf("Conns = %d, want 1: the client reconnected", got)
	}
}

func TestCallTimeout(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/", WithTimeouts(0, 150*time.Millisecond, 0, 0))
	srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", Hang: true, Times: 2})
	for i := range 2 {
		start := time.Now()
		_, err := f.Stat("hello.txt")
		var pe *gofs.PathError
		if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &pe) {
			t.Fatalf("call %d: err = %v, want a PathError wrapping DeadlineExceeded", i, err)
		}
		if d := time.Since(start); d < 100*time.Millisecond || d > 3*time.Second {
			t.Fatalf("call %d took %v", i, d)
		}
	}
	// Two timeouts in a row tore the connection down; the next call dials.
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatalf("after two timeouts: %v", err)
	}
	if got := srv.Stats().Conns; got != 2 {
		t.Fatalf("Conns = %d, want 2", got)
	}
}

func TestCallTimeoutCounterResets(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	// The call timeout also bounds the Stat that must succeed, so it leaves
	// room for a loaded CI runner; the hung LSTAT still never answers.
	f := dialTo(t, srv, "/", WithTimeouts(0, time.Second, 0, 0))
	for range 3 {
		srv.Faults().Reset()
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", Hang: true, Times: 1})
		if _, err := f.Stat("hello.txt"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
		if _, err := f.Stat("hello.txt"); err != nil { // success resets the count
			t.Fatal(err)
		}
	}
	if got := srv.Stats().Conns; got != 1 {
		t.Fatalf("Conns = %d, want 1: single timeouts must not drop the connection", got)
	}
}

func TestProtocolViolationsAreNotRetried(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		fault sftptest.Fault
		op    func(f *FS) error
	}{
		{"wrong id", sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", WrongID: 7}, func(f *FS) error { _, err := f.Stat("hello.txt"); return err }},
		{"oversized data", sftptest.Fault{Op: wire.TypeRead, Oversize: 1 << 21}, func(f *FS) error { _, err := f.ReadFile("hello.txt"); return err }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), nil)
			f := dialTo(t, srv, "/")
			srv.Faults().Add(tt.fault)
			err := tt.op(f)
			if err == nil {
				t.Fatal("hostile server accepted")
			}
			var pe *gofs.PathError
			if !errors.As(err, &pe) {
				t.Fatalf("err = %v, not a PathError", err)
			}
			if got := srv.Stats().Conns; got != 1 {
				t.Fatalf("Conns = %d: a protocol violation was retried", got)
			}
			srv.Faults().Reset()
			if _, err := f.Stat("hello.txt"); err != nil { // the next call recovers
				t.Fatalf("after violation: %v", err)
			}
		})
	}
	if !errors.Is(ErrProtocol, ErrProtocol) {
		t.Fatal("unreachable")
	}
}

func TestConcurrentReadAt(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &sftptest.Options{DirPage: 7})
	f := dialTo(t, srv, "/", WithConnLimits(16, 0), WithReadSize(16<<10))
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	want := content(1, 1<<20+12345)
	ra := file.(io.ReaderAt)
	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(i), 99)) //nolint:gosec // deterministic test data
			for range 5 {
				off := r.IntN(len(want))
				n := min(1+r.IntN(200_000), len(want)-off)
				buf := make([]byte, n)
				got, err := ra.ReadAt(buf, int64(off))
				if err != nil || got != n || !bytes.Equal(buf, want[off:off+n]) {
					errs <- errors.New("bad read")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := srv.Stats().MaxInFlight; got > 16+1 {
		t.Errorf("server saw %d requests in flight, limit is 16", got)
	}
}

func TestConcurrentMixedOperations(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch i % 4 {
			case 0:
				if b, err := f.ReadFile("music/a.flac"); err != nil || string(b) != "aaaa" {
					t.Errorf("ReadFile: %q, %v", b, err)
				}
			case 1:
				if es, err := f.ReadDir("many"); err != nil || len(es) != 40 {
					t.Errorf("ReadDir: %d, %v", len(es), err)
				}
			case 2:
				if _, err := f.Stat("dirlink/sub/c.mp3"); err != nil {
					t.Errorf("Stat: %v", err)
				}
			case 3:
				file, err := f.Open("big.bin")
				if err != nil {
					t.Errorf("Open: %v", err)
					return
				}
				defer func() { _ = file.Close() }()
				if _, err := io.CopyN(io.Discard, file, 300_000); err != nil {
					t.Errorf("CopyN: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestCloseDuringPipelinedReads(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/", WithReadSize(8<<10))
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	ra := file.(io.ReaderAt)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 900_000)
			for range 20 {
				if _, err := ra.ReadAt(buf, 0); err != nil {
					if !errors.Is(err, gofs.ErrClosed) && !errors.Is(err, gofs.ErrInvalid) && !errors.Is(err, gofs.ErrNotExist) {
						var se *Error
						if !errors.As(err, &se) {
							t.Errorf("unexpected error: %v", err)
						}
					}
					return
				}
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	if err := file.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	wg.Wait()
	// The FS is still usable and the slot is back.
	g, err := f.Open("hello.txt")
	if err != nil {
		t.Fatalf("after Close: %v", err)
	}
	_ = g.Close()
}

func TestReadFileLargeAndChunked(t *testing.T) {
	t.Parallel()
	size := readFileChunk*2 + 1234
	data := content(5, size)
	srv := start(t, fstest.MapFS{"huge": {Data: data, Mode: 0o644, ModTime: modTime}}, nil)
	f := dialTo(t, srv, "/")
	got, err := f.ReadFile("huge")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("ReadFile: %d bytes, %v", len(got), err)
	}
}

func TestPreferredReadSizeWithCopy(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/", WithReadAhead(64<<10))
	file, err := f.OpenContext(context.Background(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if got := file.(*File).PreferredReadSize(); got != 64<<10 {
		t.Fatalf("PreferredReadSize = %d", got)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, fs.NewReader(context.Background(), file)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), content(1, 1<<20+12345)) {
		t.Fatal("io.Copy through fs.Reader returned the wrong bytes")
	}
	off := WithReadAhead(-1)
	g := dialTo(t, start(t, testTree(), nil), "/", off)
	h, _ := g.Open("hello.txt")
	defer func() { _ = h.Close() }()
	if got := h.(*File).PreferredReadSize(); got != DefaultReadAhead {
		t.Fatalf("PreferredReadSize with read-ahead off = %d", got)
	}
}

func TestSizelessServerFiles(t *testing.T) {
	t.Parallel()
	// A server that sends no size: Seek from the end is refused, reads
	// still run to end of file.
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("music/a.flac")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ff := file.(*File)
	ff.info.attrs.Flags &^= wire.AttrSize
	if _, err := ff.Seek(0, io.SeekEnd); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("Seek end = %v", err)
	}
	b, err := io.ReadAll(ff)
	if err != nil || string(b) != "aaaa" {
		t.Fatalf("ReadAll = %q, %v", b, err)
	}
}
