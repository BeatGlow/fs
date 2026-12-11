package ftp

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"net"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

func TestReadFile(t *testing.T) {
	t.Parallel()
	m := testTree()
	srv := start(t, m, nil)
	f := dialTo(t, srv, "/")
	for _, name := range []string{"hello.txt", "empty", "big.bin", "music/b c.flac", "music/-la", "üñí-ñame.txt"} {
		got, err := f.ReadFile(name)
		if err != nil || !bytes.Equal(got, m[name].Data) {
			t.Errorf("ReadFile(%q) = %d bytes, %v; want %d bytes", name, len(got), err, len(m[name].Data))
		}
	}
	if _, err := f.ReadFile("music"); err == nil {
		t.Error("ReadFile(dir) succeeded")
	}
	if _, err := f.ReadFile("missing"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("ReadFile(missing) error = %v, want ErrNotExist", err)
	}
	small := dialTo(t, srv, "/", WithLimits(0, 0, 0, 10))
	if _, err := small.ReadFile("big.bin"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadFile over MaxReadFile error = %v, want ErrInvalid", err)
	}
}

func TestReadAtRanges(t *testing.T) {
	t.Parallel()
	m := testTree()
	data := m["big.bin"].Data
	srv := start(t, m, nil)
	f := dialTo(t, srv, "/", WithReads(64<<10, -1))
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	size := int64(len(data))
	tests := []struct {
		name    string
		off     int64
		n       int
		wantEOF bool
	}{
		{name: "start", off: 0, n: 1000},
		{name: "continue", off: 1000, n: 5000},
		{name: "short skip", off: 10000, n: 100},
		{name: "jump far", off: 2 << 20, n: 4096},
		{name: "back", off: 5, n: 10},
		{name: "tail", off: size - 128, n: 128},
		{name: "past end", off: size - 10, n: 20, wantEOF: true},
		{name: "beyond", off: size + 10, n: 1, wantEOF: true},
	}
	for _, tc := range tests {
		p := make([]byte, tc.n)
		n, err := ra.ReadAt(p, tc.off)
		want := data[min(tc.off, size):min(tc.off+int64(tc.n), size)]
		if (err == io.EOF) != tc.wantEOF || (err != nil && err != io.EOF) || !bytes.Equal(p[:n], want) { //nolint:errorlint // io.EOF by contract
			t.Errorf("%s: ReadAt(%d bytes at %d) = %d, %v; want %d bytes, EOF=%v", tc.name, tc.n, tc.off, n, err, len(want), tc.wantEOF)
		}
	}
	if got := srv.Count("REST"); got < 3 {
		t.Errorf("REST sent %d times, want at least 3 (jump, back, tail)", got)
	}
}

func TestSequentialReadOneTransfer(t *testing.T) {
	t.Parallel()
	m := testTree()
	srv := start(t, m, nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, fs.NewReader(context.Background(), file.(fs.File))); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	if !bytes.Equal(buf.Bytes(), m["big.bin"].Data) {
		t.Errorf("io.Copy read %d bytes, want %d", buf.Len(), len(m["big.bin"].Data))
	}
	if got := srv.Count("RETR"); got != 1 {
		t.Errorf("RETR sent %d times for a sequential read, want 1", got)
	}
}

func TestSeek(t *testing.T) {
	t.Parallel()
	m := testTree()
	data := m["big.bin"].Data
	f := dialTo(t, start(t, m, nil), "/")
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	sk := file.(io.ReadSeeker)
	for _, tc := range []struct {
		off    int64
		whence int
		want   int64
	}{
		{100, io.SeekStart, 100},
		{50, io.SeekCurrent, 155}, // after reading 5 bytes at 100
		{-10, io.SeekEnd, int64(len(data)) - 10},
	} {
		got, err := sk.Seek(tc.off, tc.whence)
		if err != nil || got != tc.want {
			t.Errorf("Seek(%d, %d) = %d, %v; want %d", tc.off, tc.whence, got, err, tc.want)
		}
		p := make([]byte, 5)
		n, err := io.ReadFull(sk, p)
		want := data[got:min(got+5, int64(len(data)))]
		if !bytes.Equal(p[:n], want) || (err != nil && n != len(want)) {
			t.Errorf("Read after Seek(%d) = %x, %v; want %x", tc.want, p[:n], err, want)
		}
	}
	for _, bad := range []struct {
		off    int64
		whence int
	}{{-1, io.SeekStart}, {0, 7}} {
		if _, err := sk.Seek(bad.off, bad.whence); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("Seek(%d, %d) error = %v, want ErrInvalid", bad.off, bad.whence, err)
		}
	}
}

func TestSmallFileCache(t *testing.T) {
	t.Parallel()
	m := testTree()
	srv := start(t, m, nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("medium.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	data := m["medium.bin"].Data
	for _, off := range []int64{30000, 0, 20000, 39990} {
		p := make([]byte, 100)
		n, err := ra.ReadAt(p, off)
		want := data[off:min(off+100, int64(len(data)))]
		if !bytes.Equal(p[:n], want) || (n < 100) != errors.Is(err, io.EOF) {
			t.Errorf("ReadAt(100 at %d) = %d, %v", off, n, err)
		}
	}
	if _, err := ra.ReadAt(make([]byte, 1), 50000); !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt beyond a cached file = %v, want EOF", err)
	}
	if got := srv.Count("RETR"); got != 1 {
		t.Errorf("RETR sent %d times for a cached file, want 1", got)
	}
}

func TestNoREST(t *testing.T) {
	t.Parallel()
	m := testTree()
	data := m["big.bin"].Data
	srv := start(t, m, &ftptest.Options{NoREST: true})
	f := dialTo(t, srv, "/", WithReads(64<<10, -1))
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	p := make([]byte, 10)
	if _, err := ra.ReadAt(p, 1000); err != nil || !bytes.Equal(p, data[1000:1010]) {
		t.Errorf("ReadAt within the skip threshold = %v", err)
	}
	if _, err := ra.ReadAt(p, 2<<20); !errors.Is(err, ErrNoRestart) || !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadAt far without REST error = %v, want ErrNoRestart", err)
	}
	// Reading on from the open transfer still works.
	if _, err := ra.ReadAt(p, 1010); err != nil || !bytes.Equal(p, data[1010:1020]) {
		t.Errorf("ReadAt continuing without REST = %v", err)
	}
}

func TestConcurrentReadAt(t *testing.T) {
	t.Parallel()
	m := testTree()
	data := m["big.bin"].Data
	srv := start(t, m, nil)
	var (
		mu         sync.Mutex
		open, peak int
	)
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, network, addr)
		if err != nil || addr != srv.Addr {
			return c, err
		}
		mu.Lock()
		open++
		peak = max(peak, open)
		mu.Unlock()
		return &countedConn{Conn: c, done: func() { mu.Lock(); open--; mu.Unlock() }}, nil
	}
	f := dialTo(t, srv, "/", WithMaxConns(4), WithReads(0, -1), WithDialer(dialer))
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	var wg sync.WaitGroup
	for g := range 12 {
		wg.Go(func() {
			for i := range 5 {
				off := int64((g*7919 + i*104729) % (len(data) - 4096))
				p := make([]byte, 4096)
				if _, err := ra.ReadAt(p, off); err != nil || !bytes.Equal(p, data[off:off+4096]) {
					t.Errorf("ReadAt(%d) = %v or wrong data", off, err)
				}
			}
		})
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if peak > 4 {
		t.Errorf("%d control connections open at once, want at most MaxConns 4", peak)
	}
}

func TestStreamIdleReturnsConnection(t *testing.T) {
	t.Parallel()
	m := testTree()
	srv := start(t, m, nil)
	f := dialTo(t, srv, "/", WithIdle(0, 0, 50*time.Millisecond), WithMaxConns(1), WithReads(0, -1))
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.(io.ReaderAt).ReadAt(make([]byte, 10), 0); err != nil {
		t.Fatal(err)
	}
	// With one connection, a stat needs the stream's connection back.
	deadline := time.Now().Add(5 * time.Second)
	for {
		open, idle := f.c.pool.Stats()
		if open == idle {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pool open=%d idle=%d: the idle stream kept its connection", open, idle)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Errorf("Stat after StreamIdle = %v", err)
	}
	// The next read starts again with REST.
	p := make([]byte, 10)
	if _, err := file.(io.ReaderAt).ReadAt(p, 10); err != nil || !bytes.Equal(p, m["big.bin"].Data[10:20]) {
		t.Errorf("ReadAt after expiry = %v", err)
	}
}

func TestDirectoryFile(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	d, err := f.Open("music")
	if err != nil {
		t.Fatal(err)
	}
	df := d.(*File)
	if _, err := df.Read(make([]byte, 1)); err == nil {
		t.Error("Read on a directory succeeded")
	}
	if _, err := df.ReadAt(make([]byte, 1), 0); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadAt on a directory = %v, want ErrInvalid", err)
	}
	if _, err := df.Seek(0, io.SeekStart); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Seek on a directory = %v, want ErrInvalid", err)
	}
	first, err := df.ReadDir(2)
	if err != nil || len(first) != 2 {
		t.Fatalf("ReadDir(2) = %v, %v", first, err)
	}
	rest, err := df.ReadDir(-1)
	if err != nil || len(rest) != 2 {
		t.Errorf("ReadDir(-1) = %d entries, %v; want 2", len(rest), err)
	}
	if _, err := df.ReadDir(1); !errors.Is(err, io.EOF) {
		t.Errorf("ReadDir at end = %v, want EOF", err)
	}
	if err := df.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
	if err := df.Close(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("second Close = %v, want ErrClosed", err)
	}
	if _, err := df.Stat(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after Close = %v, want ErrClosed", err)
	}

	file, err := f.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.(*File).ReadDir(1); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadDir on a file = %v, want ErrInvalid", err)
	}
	if n := file.(*File).PreferredReadSize(); n <= 0 {
		t.Errorf("PreferredReadSize() = %d", n)
	}
	_ = file.Close()
	if _, err := file.(*File).Read(make([]byte, 1)); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Read after Close = %v, want ErrClosed", err)
	}
}

func TestCancelMidTransfer(t *testing.T) {
	t.Parallel()
	m := fstest.MapFS{"slow.bin": {Data: content(3, 4<<20), ModTime: modTime}}
	srv := start(t, m, &ftptest.Options{ChunkDelay: 20 * time.Millisecond})
	f := dialTo(t, srv, "/", WithReads(0, -1))
	file, err := f.OpenContext(context.Background(), "slow.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	p := make([]byte, 4<<20)
	_, err = file.ReadAtContext(ctx, p, 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ReadAt with an expiring context = %v, want DeadlineExceeded", err)
	}
	// The file system still works.
	if _, err := f.Stat("slow.bin"); err != nil {
		t.Errorf("Stat after a cancelled read = %v", err)
	}
}

func TestCloseDuringTransfer(t *testing.T) {
	t.Parallel()
	m := fstest.MapFS{"slow.bin": {Data: content(4, 4<<20), ModTime: modTime}}
	srv := start(t, m, &ftptest.Options{ChunkDelay: 10 * time.Millisecond})
	f, err := Dial(context.Background(), urlFor(srv, "ftp", "/", ""), WithReads(0, -1))
	if err != nil {
		t.Fatal(err)
	}
	file, err := f.Open("slow.bin")
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() {
		_, err := file.(io.ReaderAt).ReadAt(make([]byte, 4<<20), 0)
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = f.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Error("ReadAt finished without error after Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadAt still blocked 5s after Close")
	}
	if _, err := f.Stat("slow.bin"); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after Close = %v, want ErrClosed", err)
	}
	_ = file.Close()
	if err := f.Close(); err != nil {
		t.Errorf("second Close = %v", err)
	}
}

// countedConn calls done once when closed.
type countedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *countedConn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}
