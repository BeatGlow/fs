package sftp

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// pipeDialer connects every dial to srv through an in-memory pipe, so the
// whole SSH session lives inside a synctest bubble and time is fake. srv
// itself must be created outside the bubble: its TCP listener is not.
func pipeDialer(srv *sftptest.Server) Option {
	return WithDialer(func(context.Context, string, string) (net.Conn, error) {
		c, s := sftptest.Pipe()
		go srv.ServeConn(s)
		return c, nil
	})
}

// dialPiped is dialTo for use inside a synctest bubble: the session runs over
// an in-memory pipe, so timeouts count fake time. srv must be created outside
// the bubble.
func dialPiped(t testing.TB, srv *sftptest.Server, p string, opts ...fs.OpenOption) *FS {
	t.Helper()
	return dialTo(t, srv, p, append([]fs.OpenOption{pipeDialer(srv)}, opts...)...)
}

func TestSynctestCallTimeoutAndDial(t *testing.T) {
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f, err := Dial(context.Background(), urlFor(srv, "/"), WithInsecureHostKey(), WithAgent(AgentOff), pipeDialer(srv),
			WithTimeouts(0, 10*time.Second, 0, -1))
		if err != nil {
			t.Fatal(err)
		}
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", Hang: true, Times: 2})
		for range 2 {
			begin := time.Now()
			_, err := f.Stat("hello.txt")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want deadline exceeded", err)
			}
			if d := time.Since(begin); d != 10*time.Second {
				t.Fatalf("timeout after %v, want exactly 10s of fake time", d)
			}
		}
		// The connection was replaced after the second timeout.
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		if got := srv.Stats().Conns; got != 2 {
			t.Fatalf("Conns = %d, want 2", got)
		}
		_ = f.Close()
	})
}

func TestSynctestNoLeaksAfterClose(t *testing.T) {
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f, err := Dial(context.Background(), urlFor(srv, "/"), WithInsecureHostKey(), WithAgent(AgentOff), pipeDialer(srv),
			WithTimeouts(0, 0, 0, time.Second)) // keepalive every second of fake time
		if err != nil {
			t.Fatal(err)
		}
		file, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 300_000)
		if _, err := file.(interface {
			ReadAt([]byte, int64) (int, error)
		}).ReadAt(buf, 0); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second) // several keepalives
		if _, err := f.ReadDir("many"); err != nil {
			t.Fatal(err)
		}
		_ = file.Close()
		_ = f.Close()
		// The bubble ends only when every goroutine of the client, the ssh
		// library and the fake server has exited, so a leak fails the test
		// as a deadlock.
	})
}

func TestSynctestReconnectBackoff(t *testing.T) {
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		refuse := true
		dialer := WithDialer(func(_ context.Context, _, _ string) (net.Conn, error) {
			if refuse {
				return nil, errors.New("connection refused")
			}
			c, s := sftptest.Pipe()
			go srv.ServeConn(s)
			return c, nil
		})
		refuse = false
		f, err := Dial(context.Background(), urlFor(srv, "/"), WithInsecureHostKey(), WithAgent(AgentOff), dialer,
			WithTimeouts(0, 0, 30*time.Second, -1))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		refuse = true
		srv.DropConnections()
		synctest.Wait()
		begin := time.Now()
		_, err = f.Stat("hello.txt")
		if err == nil {
			t.Fatal("Stat succeeded with the server unreachable")
		}
		if d := time.Since(begin); d > 30*time.Second {
			t.Fatalf("gave up after %v, RetryTimeout is 30s", d)
		}
		refuse = false
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatalf("after the server came back: %v", err)
		}
		_ = f.Close()
	})
}
