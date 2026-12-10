package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// bubble runs f in a synctest bubble with a client on a net.Pipe to a fake
// server. The bubble fails the test if any goroutine outlives f, so these
// tests double as leak tests: the client's reader and the server's goroutines
// must all be gone after Close.
func bubble(t *testing.T, so *sftptest.Options, cfg Config, f func(c *Client, b *sftptest.Backend)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		cc, sc := net.Pipe()
		b := sftptest.NewBackend(testFS(), so)
		served := make(chan struct{})
		go func() { defer close(served); _ = b.Serve(sc) }()
		c := New(cc, cfg)
		defer func() { _ = c.Close(); <-served }()
		if _, err := c.Init(context.Background()); err != nil {
			t.Fatal(err)
		}
		f(c, b)
	})
}

func TestContextCancelDropsLateReply(t *testing.T) {
	t.Parallel()
	rec, lg := newRecorder()
	bubble(t, nil, Config{Logger: lg, MaxInFlight: 1}, func(c *Client, b *sftptest.Backend) {
		b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, Delay: 10 * time.Second, Times: 1})
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		_, err := c.Stat(ctx, "/hello.txt")
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("err = %v after %v", err, time.Since(start))
		}
		// The abandoned request still holds the only slot, so the next call
		// waits for the late reply, which is then dropped, and succeeds.
		a, err := c.Stat(context.Background(), "/hello.txt")
		if err != nil || a.Size != 13 {
			t.Fatalf("second Stat = %+v, %v", a, err)
		}
		if time.Since(start) < 10*time.Second {
			t.Fatalf("second call finished at %v, before the late reply", time.Since(start))
		}
		select {
		case <-c.Done():
			t.Fatalf("client died: %v", c.Err())
		default:
		}
		if !rec.has("sftp late reply dropped") {
			t.Fatalf("log %v", rec.msgs)
		}
	})
}

func TestContextCancelBeforeSlot(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{MaxInFlight: 1}, func(c *Client, b *sftptest.Backend) {
		b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, Hang: true, Times: 1})
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := c.Stat(ctx, "/a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("first: %v", err)
		}
		// The hung request holds the slot; this call never gets one.
		ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
		defer cancel2()
		if _, err := c.Stat(ctx2, "/b"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second: %v", err)
		}
		if n := b.Stats().Requests[wire.TypeStat]; n != 1 {
			t.Fatalf("server saw %d STATs, want 1", n)
		}
	})
}

func TestInFlightCapBlocks(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{MaxInFlight: 2}, func(c *Client, b *sftptest.Backend) {
		b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, Delay: 5 * time.Second})
		var wg sync.WaitGroup
		start := time.Now()
		var mu sync.Mutex
		var finish []time.Duration
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := c.Stat(context.Background(), "/hello.txt"); err != nil {
					t.Error(err)
				}
				mu.Lock()
				finish = append(finish, time.Since(start))
				mu.Unlock()
			}()
		}
		wg.Wait()
		// Two at a time, five seconds each: two finish at 5s, two at 10s.
		if len(finish) != 4 || finish[1] != 5*time.Second || finish[3] != 10*time.Second {
			t.Fatalf("finish times %v", finish)
		}
	})
}

func TestCloseFailsPending(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{}, func(c *Client, b *sftptest.Backend) {
		b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, Hang: true})
		errs := make(chan error, 3)
		for range 3 {
			go func() { _, err := c.Stat(context.Background(), "/x"); errs <- err }()
		}
		time.Sleep(time.Second) // let all three go out
		if err := c.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Close: %v", err)
		}
		for range 3 {
			if err := <-errs; !errors.Is(err, ErrClosed) {
				t.Fatalf("pending call: %v", err)
			}
		}
		select {
		case <-c.Done():
		default:
			t.Fatal("Done not closed")
		}
		if !errors.Is(c.Err(), ErrClosed) {
			t.Fatalf("Err = %v", c.Err())
		}
		if _, err := c.Stat(context.Background(), "/x"); !errors.Is(err, ErrClosed) {
			t.Fatalf("call after Close: %v", err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	})
}

func TestDroppedConnection(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{}, func(c *Client, b *sftptest.Backend) {
		b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, Drop: true})
		_, err := c.Stat(context.Background(), "/x")
		if err == nil || errors.Is(err, ErrClosed) {
			t.Fatalf("err = %v", err)
		}
		<-c.Done()
		if c.Err() == nil || errors.Is(c.Err(), ErrClosed) {
			t.Fatalf("Err = %v", c.Err())
		}
		// Every later call reports the same cause without touching the wire.
		if _, err2 := c.Stat(context.Background(), "/x"); err2 == nil || err2.Error() != c.Err().Error() {
			t.Fatalf("later call: %v", err2)
		}
		if _, err := c.Init(context.Background()); err == nil {
			t.Fatal("Init on a dead client")
		}
	})
}

func TestWrongRequestID(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{}, func(c *Client, b *sftptest.Backend) {
		b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, WrongID: 1000})
		if _, err := c.Stat(context.Background(), "/x"); err == nil {
			t.Fatal("want error")
		}
		<-c.Done()
		if !errors.Is(c.Err(), ErrProtocol) {
			t.Fatalf("Err = %v", c.Err())
		}
	})
}

func TestOversizedPacket(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{MaxReadSize: 1000}, func(c *Client, b *sftptest.Backend) {
		h, err := c.Open(context.Background(), "/big.bin")
		if err != nil {
			t.Fatal(err)
		}
		b.Faults().Add(sftptest.Fault{Op: wire.TypeRead, Oversize: 50_000})
		_, err = c.Read(context.Background(), h, 0, 100)
		if err == nil {
			t.Fatal("want error")
		}
		<-c.Done()
		if !errors.Is(c.Err(), wire.ErrTooLong) {
			t.Fatalf("Err = %v", c.Err())
		}
	})
}

func TestGarbageFromServer(t *testing.T) {
	t.Parallel()
	frames := map[string][]byte{
		"zero length":  {0, 0, 0, 0},
		"unknown type": {0, 0, 0, 5, 99, 0, 0, 0, 1},
		"request type": {0, 0, 0, 9, byte(wire.TypeStat), 0, 0, 0, 1, 0, 0, 0, 0},
		"bad attrs":    {0, 0, 0, 9, byte(wire.TypeAttrs), 0, 0, 0, 1, 0, 0, 0, 0x10},
		"truncated":    {0, 0, 0, 20, byte(wire.TypeStatus), 0},
	}
	for name, frame := range frames {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cc, sc := net.Pipe()
				go func() {
					_, _, _ = wire.ReadFrame(sc, 0) // INIT
					b, _ := wire.Marshal(nil, &wire.VersionReply{Version: 3}, 0)
					_, _ = sc.Write(b)
					_, _, _ = wire.ReadFrame(sc, 0) // the STAT
					_, _ = sc.Write(frame)
					_ = sc.Close()
				}()
				c := New(cc, Config{})
				if _, err := c.Init(context.Background()); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Stat(context.Background(), "/x"); err == nil {
					t.Fatal("want error")
				}
				<-c.Done()
				if c.Err() == nil {
					t.Fatal("Err nil")
				}
				_ = c.Close()
			})
		})
	}
}

func TestServerClosesDuringInit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cc, sc := net.Pipe()
		go func() { _, _, _ = wire.ReadFrame(sc, 0); _ = sc.Close() }()
		c := New(cc, Config{})
		defer func() { _ = c.Close() }()
		if _, err := c.Init(context.Background()); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestWriteFailureKillsClient(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cc, sc := net.Pipe()
		_ = sc.Close() // every write fails
		c := New(cc, Config{})
		_, err := c.Init(context.Background())
		if err == nil {
			t.Fatal("want error")
		}
		<-c.Done()
		_ = c.Close()
	})
}

func TestRequestTooLargeIsLocalError(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{MaxPacket: 200}, func(c *Client, _ *sftptest.Backend) {
		long := make([]byte, 300)
		for i := range long {
			long[i] = 'a'
		}
		if _, err := c.Stat(context.Background(), string(long)); !errors.Is(err, wire.ErrTooLong) {
			t.Fatalf("err = %v", err)
		}
		// Nothing was sent, nothing leaked, the client lives.
		if _, err := c.Stat(context.Background(), "/hello.txt"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestCloseDetachedAfterCancel(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{}, func(c *Client, b *sftptest.Backend) {
		ctx, cancel := context.WithCancel(context.Background())
		// Cancel after OPENDIR succeeded: the listing fails but the handle
		// must still be closed on the server.
		b.Faults().Add(sftptest.Fault{Op: wire.TypeReadDir, Delay: time.Second})
		go func() { time.Sleep(500 * time.Millisecond); cancel() }()
		if _, err := c.ReadDir(ctx, "/music"); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		time.Sleep(2 * time.Second)
		if st := b.Stats(); st.OpenHandles != 0 {
			t.Fatalf("%d handles still open", st.OpenHandles)
		}
	})
}

func TestIDsSkipZeroAndWrap(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{}, func(c *Client, _ *sftptest.Backend) {
		c.mu.Lock()
		c.nextID = ^uint32(0) - 1
		c.mu.Unlock()
		for range 4 {
			if _, err := c.Stat(context.Background(), "/hello.txt"); err != nil {
				t.Fatal(err)
			}
		}
		c.mu.Lock()
		got := c.nextID
		c.mu.Unlock()
		if got != 3 {
			t.Fatalf("nextID = %d after wrap, want 3 (max, 1, 2, 3: 0 is reserved for INIT)", got)
		}
	})
}

// TestReadDirDoesNotWaitForClose checks that a listing returns once its
// CLOSE is written, that the late CLOSE reply frees the in-flight slot, and
// that a failed CLOSE is logged and kills nothing.
func TestReadDirDoesNotWaitForClose(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		fault   sftptest.Fault
		wantLog bool
	}{
		{"slow close", sftptest.Fault{Op: wire.TypeClose, Delay: 10 * time.Second, Times: 1}, false},
		{"failed close", sftptest.Fault{Op: wire.TypeClose, Delay: 10 * time.Second, HasStatus: true, Status: wire.StatusFailure, Times: 1}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec, lg := newRecorder()
			bubble(t, nil, Config{Logger: lg, MaxInFlight: 2}, func(c *Client, b *sftptest.Backend) {
				b.Faults().Add(tt.fault)
				start := time.Now()
				ents, err := c.ReadDir(context.Background(), "/music")
				if err != nil || len(ents) != 3 {
					t.Fatalf("ReadDir = %d entries, %v", len(ents), err)
				}
				if d := time.Since(start); d != 0 {
					t.Fatalf("ReadDir took %v: it waited for the CLOSE reply", d)
				}
				if len(c.slot) != 1 {
					t.Fatalf("%d slots held, want 1 for the unanswered CLOSE", len(c.slot))
				}
				// With MaxInFlight 2 the other slot is free, so calls go on.
				if _, err := c.Stat(context.Background(), "/hello.txt"); err != nil {
					t.Fatal(err)
				}
				time.Sleep(11 * time.Second)
				synctest.Wait()
				if len(c.slot) != 0 {
					t.Fatalf("%d slots held after the CLOSE reply", len(c.slot))
				}
				if got := rec.has("sftp detached request failed"); got != tt.wantLog {
					t.Fatalf("failure logged = %v, want %v (log %v)", got, tt.wantLog, rec.msgs)
				}
				if rec.has("sftp late reply dropped") {
					t.Fatalf("a detached reply was logged as a late reply: %v", rec.msgs)
				}
				select {
				case <-c.Done():
					t.Fatalf("client died: %v", c.Err())
				default:
				}
			})
		})
	}
}

// TestDetachedCloseBoundedByInFlight checks that unanswered CLOSEs hold
// in-flight slots, so they cannot pile up without limit: with every slot
// taken, the next listing waits.
func TestDetachedCloseBoundedByInFlight(t *testing.T) {
	t.Parallel()
	bubble(t, nil, Config{MaxInFlight: 2}, func(c *Client, b *sftptest.Backend) {
		b.Faults().Add(sftptest.Fault{Op: wire.TypeClose, Delay: 10 * time.Second})
		for range 2 {
			if _, err := c.ReadDir(context.Background(), "/music"); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		if _, err := c.Stat(context.Background(), "/hello.txt"); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < 9*time.Second {
			t.Fatalf("Stat ran after %v with both slots held by CLOSEs", d)
		}
	})
}

// slowCloseConn is a net.Conn whose Close reports that it started and then
// waits for release, as an SSH channel's Close waits for the peer.
type slowCloseConn struct {
	net.Conn
	closing chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *slowCloseConn) Close() error {
	c.once.Do(func() { close(c.closing) })
	<-c.release
	return c.Conn.Close()
}

// TestDeadBeforeFailureIsVisible checks that no call reports the connection's
// failure while Done is still open. The retry loop in package sftp decides by
// Done whether an error means a lost connection, so an error seen early
// escapes the retry. It used to happen to a request sent while fail was still
// closing the connection.
func TestDeadBeforeFailureIsVisible(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cc, sc := net.Pipe()
		b := sftptest.NewBackend(testFS(), nil)
		served := make(chan struct{})
		go func() { defer close(served); _ = b.Serve(sc) }()
		conn := &slowCloseConn{Conn: cc, closing: make(chan struct{}), release: make(chan struct{})}
		c := New(conn, Config{})
		if _, err := c.Init(context.Background()); err != nil {
			t.Fatal(err)
		}
		b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, Times: 1, Drop: true})
		first := make(chan error, 1)
		go func() { _, err := c.Stat(context.Background(), "/x"); first <- err }()
		<-conn.closing // the reader saw EOF and fail is closing the connection

		_, err := c.Stat(context.Background(), "/hello.txt")
		select {
		case <-c.Done():
		default:
			t.Errorf("Stat returned %v while Done was still open", err)
		}
		if err == nil {
			t.Error("Stat on a failing client succeeded")
		}

		close(conn.release)
		if err := <-first; err == nil {
			t.Error("Stat with a dropped connection succeeded")
		}
		_ = c.Close()
		<-served
	})
}
