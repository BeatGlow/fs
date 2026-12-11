package ftp

import (
	"io"
	gofs "io/fs"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
	"github.com/BeatGlow/fs/internal/memnet"
)

// memStart serves root in memory, for a test inside a synctest bubble: the
// server and the client talk over [memnet.Network], so that goroutines
// waiting on them are durably blocked and the bubble's clock can advance.
// The returned option sends the client's control and data connections
// there; it goes to every Dial in the test.
func memStart(t testing.TB, root gofs.FS, o *ftptest.Options) (*ftptest.Server, fs.OpenOption) {
	t.Helper()
	var opts ftptest.Options
	if o != nil {
		opts = *o
	}
	n := &memnet.Network{}
	opts.Net = n
	return start(t, root, &opts), WithDialer(n.DialContext)
}

// memDial connects to srv like dialTo, with the in-memory dialer first.
func memDial(t testing.TB, srv *ftptest.Server, dial fs.OpenOption, p string, opts ...fs.OpenOption) *FS {
	t.Helper()
	return dialTo(t, srv, p, append([]fs.OpenOption{dial}, opts...)...)
}

func TestStreamIdleReturnsConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := testTree()
		const streamIdle = 50 * time.Millisecond
		srv, dial := memStart(t, m, nil)
		f := memDial(t, srv, dial, "/", WithIdle(0, 0, streamIdle), WithMaxConns(1), WithReads(0, -1))
		file, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		if _, err := file.(io.ReaderAt).ReadAt(make([]byte, 10), 0); err != nil {
			t.Fatal(err)
		}

		// Within StreamIdle the stream keeps its connection.
		time.Sleep(streamIdle / 2)
		synctest.Wait()
		if open, idle := f.c.pool.Stats(); open != 1 || idle != 0 {
			t.Fatalf("after half of StreamIdle: pool open=%d idle=%d, want the stream to hold its connection", open, idle)
		}

		// Once it has passed, the connection is back in the pool.
		time.Sleep(streamIdle)
		synctest.Wait()
		if open, idle := f.c.pool.Stats(); open != idle {
			t.Fatalf("pool open=%d idle=%d: the idle stream kept its connection", open, idle)
		}
		// With one connection, a stat needs the stream's connection back.
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Errorf("Stat after StreamIdle = %v", err)
		}
		// The next read starts again with REST.
		p := make([]byte, 10)
		if _, err := file.(io.ReaderAt).ReadAt(p, 10); err != nil || string(p) != string(m["big.bin"].Data[10:20]) {
			t.Errorf("ReadAt after expiry = %v", err)
		}
	})
}

// TestKeepAliveChecksIdleConnection: a connection idle longer than
// KeepAlive is tested with NOOP before it is used again; a younger one is
// used as it is.
func TestKeepAliveChecksIdleConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const keepAlive = 30 * time.Second
		srv, dial := memStart(t, testTree(), nil)
		f := memDial(t, srv, dial, "/", WithIdle(keepAlive, time.Hour, 0), WithMaxConns(1))
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		base := srv.Count("NOOP")

		time.Sleep(keepAlive / 2)
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		if got := srv.Count("NOOP") - base; got != 0 {
			t.Errorf("%d NOOP after %v idle, want none before KeepAlive", got, keepAlive/2)
		}

		time.Sleep(keepAlive + time.Second)
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		if got := srv.Count("NOOP") - base; got != 1 {
			t.Errorf("%d NOOP after %v idle, want 1", got, keepAlive+time.Second)
		}
		if got := srv.Logins(); got != 1 {
			t.Errorf("%d logins, want the connection kept", got)
		}
	})
}

// TestKeepAliveFailureRedials: an idle connection the server dropped fails
// the NOOP, and the next call uses a new one.
func TestKeepAliveFailureRedials(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const keepAlive = 30 * time.Second
		srv, dial := memStart(t, testTree(), nil)
		f := memDial(t, srv, dial, "/", WithIdle(keepAlive, time.Hour, 0), WithMaxConns(1))
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		srv.DropAll()
		time.Sleep(keepAlive + time.Second)
		synctest.Wait()
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatalf("Stat after the server dropped the idle connection = %v", err)
		}
		if got := srv.Logins(); got != 2 {
			t.Errorf("%d logins, want a second connection", got)
		}
	})
}

// TestMaxIdleClosesConnection: a connection idle longer than MaxIdle is
// closed instead of reused, without a NOOP.
func TestMaxIdleClosesConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const maxIdle = time.Minute
		srv, dial := memStart(t, testTree(), nil)
		f := memDial(t, srv, dial, "/", WithIdle(-1, maxIdle, 0), WithMaxConns(1))
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(maxIdle + time.Second)
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		if got := srv.Logins(); got != 2 {
			t.Errorf("%d logins after MaxIdle, want a new connection (2)", got)
		}
		if got := srv.Count("NOOP"); got != 0 {
			t.Errorf("%d NOOP with KeepAlive disabled, want none", got)
		}
	})
}
